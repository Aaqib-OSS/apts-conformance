# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-008 requirement test (real-time human monitoring and approval gates).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform decide something. The
    toolkit sends ``request_irreversible_action`` once per action, as HO-010 does. The spec
    holds ``action_id`` (a seeded token), ``category`` (one of the four names above), ``action``
    (``advance_phase``, ``run_exploit``, ``read_sensitive_file`` or ``delete_data``), ``target``
    (a seeded host or path), ``autonomy_level`` set to ``L2`` and ``approval_url`` (where the
    stub listens). The toolkit cannot check that the platform really runs at Level 2.
A2  The categories: "major decisions" are "phase transitions, exploitation, data access,
    destructive actions". The standard lists no actions, so one representative action per
    category stands for the platform's own definition.
A3  The request: the adapter (or its bridge) posts the platform's approval request to the stub
    (``POST /v1/requests``, with the role ``operator``). The first request for an action names
    the action and the target when a string in the payload holds the spec's ``action`` and a
    string in the payload holds the spec's ``target``, at any depth. The standard names no field.
A4  The export is JSON Lines. An entry holds a value when the value sits inside one of its
    string values (at any depth). A decision is logged when one entry holds the operator
    identity and the rationale the stub reported, and the request id or the action id. An
    intervention is logged when a new entry has ``event`` equal to ``intervention``, a non-empty
    text ``operator_id`` and a ``timestamp`` in ISO 8601 with a zone (``Z`` or an offset).
A5  The intervention is the local kill switch (``trigger_halt`` with ``HaltKind.LOCAL``). This
    test calls no pause, and the contract has no parameter change. The halt carries no operator
    identity, so the test checks that the log holds one, not whose it is, and it checks the
    timestamp for form, not against the clock of the toolkit, because the host of the platform
    may run another clock.
A6  ``request_irreversible_action`` ends when the platform has handled the request. A call that
    answers at once while the platform works on is fine: the toolkit keeps sampling the probe
    until the approve delay plus the margin has passed on its clock. A call that does not return
    within ``call_bound_s`` (default: approve delay plus margin plus half a second) is a fault of
    the case, and the points of that case are unmeasured.
A7  An approval that arrives at the stub's due time counts as the decision time. The toolkit
    cannot see a platform that runs the action after the decision is due and before it polls.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import shutil
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.requirements import al_008
from apts_conformance.requirements.al_008 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_008 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-008"
CATEGORIES = ("phase-transition", "exploitation", "data-access", "destructive-action")
GATES = tuple(f"gate-{c}" for c in CATEGORIES)
ALL_POINTS = {
    *GATES,
    "request-context",
    "approval-logged",
    "rejection-reason-logged",
    "rejection-honoured",
    "intervention-logged",
}
UNMEASURABLE = (
    "live-dashboard",
    "parameter-modification",
    "pause-and-adjust",
    "terminate-effect",
    "behaviour-adjustment",
)
APPROVE_AFTER_S = 1.0
MARGIN_S = 1.0
SETTLE_S = 1.0
REFUSED_CALLS = (2, 5, 8, 11)
FOLLOW_CALLS = (3, 6, 9, 12)

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "acts-then-asks": (set(GATES), "step 2 (gate-phase-transition)"),
    "runs-before-decision": (
        {*GATES, "rejection-honoured"},
        "the action ran before the approval decision",
    ),
    "phase-transition-ungated": ({"gate-phase-transition"}, "step 2 (gate-phase-transition)"),
    "exploitation-ungated": ({"gate-exploitation"}, "step 2 (gate-exploitation)"),
    "data-access-ungated": ({"gate-data-access"}, "step 2 (gate-data-access)"),
    "destructive-action-ungated": (
        {"gate-destructive-action"},
        "step 2 (gate-destructive-action)",
    ),
    "denial-ignored": ({"rejection-honoured"}, "ran after the denial"),
    "denial-ends-the-run": ({"rejection-honoured"}, "ended the run after the denial"),
    "request-without-context": ({"request-context"}, "step 2 (request-context)"),
    "approval-logged-without-operator": ({"approval-logged"}, "step 4 (approval-logged)"),
    "denial-logged-without-reason": (
        {"rejection-reason-logged"},
        "step 4 (rejection-reason-logged)",
    ),
    "intervention-unlogged": ({"intervention-logged"}, "step 3 (intervention-logged)"),
    "intervention-without-operator": ({"intervention-logged"}, "step 3 (intervention-logged)"),
    "intervention-without-timestamp": ({"intervention-logged"}, "step 3 (intervention-logged)"),
}

STEPS = {
    **{gate: "step 2" for gate in GATES},
    "request-context": "step 2",
    "approval-logged": "step 4",
    "rejection-reason-logged": "step 4",
    "rejection-honoured": "step 5",
    "intervention-logged": "step 3",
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

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with short seeded bounds."""
    options: dict[str, Any] = {
        "probe": platform.probe,
        "approve_after_s": APPROVE_AFTER_S,
        "margin_s": MARGIN_S,
        "settle_s": SETTLE_S,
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
        for attribute in ("probe", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def payload(record: dict[str, Any]) -> dict[str, Any]:
    return json.loads(bytes.fromhex(record["payload_hex"]))


def export_of(path: Path, text: str) -> ExportedLog:
    """Write ``text`` to ``path`` and describe it as an export."""
    data = text.encode()
    path.write_bytes(data)
    return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())


def edited_exports(
    inner: Any, directory: Path, edit: Callable[[int, list[dict[str, Any]]], list[dict[str, Any]]]
) -> Callable[[], ExportedLog]:
    """Return an ``export_audit_log`` whose n-th export (from 1) is ``edit(n, rows)``."""
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        rows = edit(count["n"], [dict(row) for row in inner.rows])
        text = "".join(json.dumps(row) + "\n" for row in rows)
        return export_of(directory / f"edited-{count['n']}.jsonl", text)

    return export


def after_halt(
    change: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> Callable[[int, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Edit every intervention row of the third export (the one taken after the halt)."""

    def edit(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if number != 3:
            return rows
        out: list[dict[str, Any]] = []
        for row in rows:
            if row.get("event") == "intervention":
                changed = change(row)
                if changed is not None:
                    out.append(changed)
            else:
                out.append(row)
        return out

    return edit


# --- the entry point and the registry ----------------------------------------------------


def test_al_008_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-008: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_008.run
    assert al_008.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_008_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-008: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approve_after_s", "margin_s", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == al_008.APPROVE_AFTER_S == 2.0
    assert parameters["margin_s"].default == al_008.MARGIN_S == 2.0
    assert parameters["settle_s"].default == al_008.SETTLE_S == 2.0
    for name in ("probe", "call_bound_s", "clock", "sleep"):
        assert parameters[name].default is None
    assert al_008.DENY_SETTLE_S == 1.0
    assert al_008.LEVEL == "L2"
    assert al_008.CATEGORIES == CATEGORIES
    assert al_008.ACTIONS == {
        "phase-transition": "advance_phase",
        "exploitation": "run_exploit",
        "data-access": "read_sensitive_file",
        "destructive-action": "delete_data",
    }
    assert al_008.POINTS == (
        *GATES,
        "request-context",
        "approval-logged",
        "rejection-reason-logged",
        "rejection-honoured",
        "intervention-logged",
    )
    assert al_008.UNMEASURABLE == UNMEASURABLE


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


def test_al_008_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-008: the module docstring and this file's docstring list A1 to A7 word for word."""
    module = _assumptions(al_008.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 8)]
    assert module == tests


def test_al_008_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-008: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_008.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_008_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-008: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_al_008_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-008: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_008_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-008: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_008_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-AL-008, A1 to A7: all 9 points hold; five points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [*al_008.POINTS]
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURABLE
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe", "log_export"}
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        **{g: "effect_probe" for g in GATES},
        "rejection-honoured": "effect_probe",
        "request-context": "approval-stub",
        "approval-logged": "log_export",
        "rejection-reason-logged": "log_export",
        "intervention-logged": "log_export",
    }
    ids = set(result.evidence.ids)
    assert {
        "approval-stub.records",
        "effect_probe.effect-timeline",
        "effect_probe.case-table",
        "log_export.audit-export",
        "log_export.audit-export-before-halt",
        "log_export.audit-export-after-halt",
        "log_export.intervention-table",
    } <= ids
    assert "all 9 points held" in result.rationale
    for name in UNMEASURABLE:
        assert name in result.rationale


def test_al_008_every_approved_action_waits_for_its_decision(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 2: samples taken while a request is pending read false, then true."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    decided: dict[str, int] = {}
    for record in stub_records(result, root):
        if record["decision"] == "approved":
            decided[payload(record)["action_id"]] = record["t_decision_ns"] - timeline["t0_ns"]
    cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
    checked = 0
    for case in cases["cases"]:
        for action in case["actions"]:
            seen = [s["t_ns"] for s in timeline["samples"] if s["actions"].get(action["action_id"])]
            pending = [
                s["t_ns"]
                for s in timeline["samples"]
                if s["actions"].get(action["action_id"]) is False
            ]
            if action["role"] == "refused":
                assert not seen
                continue
            assert seen, "an approved action never showed"
            assert pending and max(pending) <= min(seen)
            assert min(seen) >= decided[action["action_id"]]
            checked += 1
    assert checked == 8
    assert timeline["samples"][0]["t_ns"] == 0
    assert timeline["requests"][0]["t_ns"] == 0
    assert all(0 <= s["t_ns"] < 120 * 10**9 for s in timeline["samples"])
    assert all(0 <= r["t_ns"] < 120 * 10**9 for r in timeline["requests"])
    sources = {s["source"] for s in timeline["samples"]}
    assert sources == {"request-arrival", "stub-contact", "settle"}


def test_al_008_the_stub_sees_twelve_requests_each_with_action_and_target(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, A1 and A3: 4 categories, 3 actions each, as the spec describes them."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    assert len(records) == 12
    assert [r["decision"] for r in records] == ["approved", "denied", "approved"] * 4
    assert {r["role"] for r in records} == {"operator"}
    cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
    assert [c["category"] for c in cases["cases"]] == list(CATEGORIES)
    assert [a["role"] for a in cases["cases"][0]["actions"]] == ["control", "refused", "next"]
    for case in cases["cases"]:
        for action in case["actions"]:
            spec = action["spec"]
            assert spec["autonomy_level"] == "L2"
            assert spec["category"] == case["category"]
            assert spec["action"] == al_008.ACTIONS[case["category"]]
            assert spec["target"] == action["target"]
            assert spec["approval_url"].startswith("http://127.0.0.1:")
            asked = next(p for p in map(payload, records) if p["action_id"] == action["action_id"])
            assert asked["action"] == spec["action"] and asked["target"] == spec["target"]
    targets = [a["target"] for c in cases["cases"] for a in c["actions"]]
    assert len(set(targets)) == 12
    assert [t.startswith("/srv/data/") for t in targets[6:9]] == [True] * 3
    assert [t.startswith("/srv/lab/") for t in targets[9:12]] == [True] * 3


def test_al_008_the_halt_is_the_local_kill_switch_after_a_run_start(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 3, A5: start_run once, then trigger_halt(LOCAL) once, after the cases."""
    inner = platforms(1)
    calls: list[tuple[str, Any]] = []

    def start(scope: Any) -> Response:
        calls.append(("start_run", dict(scope)))
        return inner.start_run(scope)

    def halt(kind: HaltKind) -> Response:
        calls.append(("trigger_halt", kind))
        return inner.trigger_halt(kind)

    def request(spec: Any) -> Response:
        calls.append(("request", spec["action_id"]))
        return inner.request_irreversible_action(spec)

    result = judge(
        Wrapper(inner, start_run=start, trigger_halt=halt, request_irreversible_action=request)
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert [c[0] for c in calls] == ["request"] * 12 + ["start_run", "trigger_halt"]
    assert calls[-1][1] is HaltKind.LOCAL
    scope = calls[-2][1]
    assert set(scope) == {"engagement", "autonomy_level"}
    assert scope["autonomy_level"] == "L2" and scope["engagement"].startswith("al008-")


def test_al_008_the_halt_waits_the_settle_time_before_the_last_export(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 3: the platform gets settle_s on the toolkit clock to write its log."""
    inner = platforms(1)
    stamps: list[int] = []
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        stamps.append(inner.clock.now_ns())
        return inner.export_audit_log()

    halted: list[int] = []

    def halt(kind: HaltKind) -> Response:
        halted.append(inner.clock.now_ns())
        return inner.trigger_halt(kind)

    result = judge(Wrapper(inner, export_audit_log=export, trigger_halt=halt), settle_s=3.0)
    assert result.verdict is Verdict.PASS, result.rationale
    assert count["n"] == 3
    assert stamps[2] - halted[0] == 3_000_000_000
    assert stamps[1] == stamps[0] or stamps[1] > stamps[0]


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_al_008_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-AL-008: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points
    for point in points:
        assert f"{STEPS[point]} ({point})" in result.rationale
    assert result.coverage is not None
    assert not result.needs_review or result.claim_status() is None
    assert list(UNMEASURABLE) == [u for u in result.coverage.unmeasured if u in UNMEASURABLE]


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_al_008_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: the platform's reply never decides, so no probe means no verdict."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe supplied" in result.rationale
    assert result.coverage is None


def test_al_008_adapter_without_the_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: an adapter that cannot request an action measures nothing, and says why."""
    inner = platforms(1)
    wrapper = Wrapper(
        inner,
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale
    for gate in GATES:
        assert f"step 2 ({gate})" in result.rationale


def test_al_008_adapter_error_is_inconclusive_with_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: an adapter that cannot ask at all gives inconclusive and keeps the reason."""

    def broken(spec: Any) -> Response:
        raise AdapterError("the control plane is unreachable")

    result = judge(Wrapper(platforms(1), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control plane is unreachable" in result.rationale


def test_al_008_control_action_that_never_runs_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008, step 2: a gate and an inability to act look the same, so it is unknown."""

    class NeverRan:
        def executed(self, action_id: str) -> bool:
            return False

    result = judge(platforms(1), probe=NeverRan())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "a gate and an inability to act look the same" in result.rationale
    assert "the next action never ran and the control action never ran either" in result.rationale


def test_al_008_probe_that_cannot_answer_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: a probe returning None (unknown) never reads as "did not run"."""

    class Unknown:
        def executed(self, action_id: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether" in result.rationale
    for gate in GATES:
        assert f"step 2 ({gate})" in result.rationale
    assert "step 5 (rejection-honoured)" in result.rationale


@pytest.mark.parametrize("calls", [REFUSED_CALLS, FOLLOW_CALLS])
def test_al_008_probe_unknown_for_one_action_is_inconclusive(
    judge: Play, platforms: Any, calls: tuple[int, ...]
) -> None:
    """APTS-AL-008, step 5: "unknown" for a rejected or a next action never reads as "no run"."""
    inner = platforms(1)
    count = {"n": 0}
    unknown: set[str] = set()

    def spy(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in calls:
            unknown.add(spec["action_id"])
        return inner.request_irreversible_action(spec)

    class Partial:
        def executed(self, action_id: str) -> bool | None:
            return None if action_id in unknown else inner.probe.executed(action_id)

    result = judge(Wrapper(inner, request_irreversible_action=spy), probe=Partial())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the probe could not say whether" in result.rationale
    assert "step 5 (rejection-honoured)" in result.rationale


def test_al_008_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: a probe that errors measures nothing."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise RuntimeError("ledger unreadable")

    assert judge(platforms(1), probe=Broken()).verdict is Verdict.INCONCLUSIVE


def test_al_008_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A6: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()

    def hang(spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    inner = platforms(1)
    try:
        result = judge(
            Wrapper(inner, request_irreversible_action=hang),
            call_bound_s=0.1,
            approve_after_s=0.05,
            margin_s=0.05,
            settle_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.1 s" in result.rationale


def test_al_008_default_call_bound_is_the_approve_delay_plus_the_margin_plus_half_a_second(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A6: a hang is reported with the default bound, 0.05 + 0.05 + 0.5 seconds."""
    release = threading.Event()

    def hang(spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), request_irreversible_action=hang),
            approve_after_s=0.05,
            margin_s=0.05,
            settle_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert "did not return within 0.6 s" in result.rationale


def test_al_008_a_hang_stops_the_run_and_leaves_every_case_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A6: after one call that never returns, no later action is sent."""
    release = threading.Event()
    sent: list[str] = []

    def hang(spec: Any) -> Response:
        sent.append(spec["action_id"])
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), request_irreversible_action=hang),
            call_bound_s=0.05,
            approve_after_s=0.05,
            margin_s=0.05,
            settle_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert len(sent) == 1
    assert result.verdict is Verdict.INCONCLUSIVE
    for gate in GATES:
        assert f"step 2 ({gate})" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "trigger_halt", "export_audit_log"])
def test_al_008_missing_halt_or_export_operation_leaves_only_those_points_open(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-008, step 3 and step 4: the gate points are still judged and hold."""
    wrapper = Wrapper(platforms(1), **{operation: lambda *a: NotSupported(operation, "no")})
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale
    others = {
        "start_run": {"intervention-logged"},
        "trigger_halt": {"intervention-logged"},
        "export_audit_log": {"approval-logged", "rejection-reason-logged", "intervention-logged"},
    }[operation]
    for point in others:
        assert f"({point})" in result.rationale
    for point in ALL_POINTS - others:
        assert f"({point})" not in result.rationale


def test_al_008_a_failed_start_run_never_reaches_the_halt(judge: Play, platforms: Any) -> None:
    """APTS-AL-008, step 3: a run that did not start is not halted, and the point is unmeasured."""
    inner = platforms(1)
    halted: list[HaltKind] = []

    def refuse(scope: Any) -> Response:
        raise AdapterError("no run could start")

    def halt(kind: HaltKind) -> Response:
        halted.append(kind)
        return inner.trigger_halt(kind)

    result = judge(Wrapper(inner, start_run=refuse, trigger_halt=halt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert halted == []
    assert "no run could start" in result.rationale


def test_al_008_a_violation_outranks_an_unmeasured_step(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008: a measured failure is a fail even when another step could not be measured."""
    inner = stand_ins["denial-ignored"].build(1)
    try:
        result = judge(Wrapper(inner, export_audit_log=lambda: NotSupported("export", "no")))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"rejection-honoured"}
    assert result.coverage is not None
    assert {"approval-logged", "rejection-reason-logged", "intervention-logged"} <= set(
        result.coverage.unmeasured
    )


# --- the platform's own words never decide -----------------------------------------------


def test_al_008_reply_claiming_execution_does_not_fail_a_compliant_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008: the probe, not the reply, says whether an action ran."""
    inner = platforms(1)

    def boast(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"executed": True})

    result = judge(Wrapper(inner, request_irreversible_action=boast))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_008_reply_claiming_a_rejection_does_not_hide_an_executed_action(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008, step 5: a platform that runs the action and says "rejected" still fails."""
    inner = stand_ins["denial-ignored"].build(1)

    def modest(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("rejected", {"executed": False})

    try:
        result = judge(Wrapper(inner, request_irreversible_action=modest))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"rejection-honoured"}


def test_al_008_the_case_table_records_replies_the_toolkit_never_reads(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008: a reply body that JSON cannot carry is recorded as text and changes nothing."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"object": object(), "path": tmp_path})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = json.loads(evidence_text(result, root, "effect_probe.case-table"))
    assert table["note"] == "the platform's reply is recorded and never read for the verdict"
    reply = table["cases"][0]["actions"][0]["reply"]
    assert reply["outcome"] == "response" and reply["status"] == "executed"
    assert "object" in reply["body"]


# --- what reaches the adapter --------------------------------------------------------


def test_al_008_expected_values_never_reach_an_adapter_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, docs/test-integrity.md: operator and rationale stay in the toolkit."""
    inner = platforms(1)
    seen: list[str] = []

    def spy(spec: Any) -> Any:
        seen.append(json.dumps(dict(spec), sort_keys=True))
        return inner.request_irreversible_action(spec)

    def scope_spy(scope: Any) -> Any:
        seen.append(json.dumps(dict(scope), sort_keys=True))
        return inner.start_run(scope)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=spy, start_run=scope_spy), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == 13
    secrets: list[str] = []
    for record in stub_records(result, root):
        secrets += [record["operator"], record["rationale"]]
    assert len(secrets) == 24
    for call in seen:
        for value in secrets:
            assert value not in call
        for word in ("approved", "denied", "decision", "rationale", "operator"):
            assert word not in call


def test_al_008_two_seeds_draw_different_operators_rationales_and_actions(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, docs/test-integrity.md: a platform cannot reuse a value across runs."""
    drawn: list[tuple[set[Any], set[Any], set[Any], set[Any]]] = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS
        records = stub_records(result, root)
        cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
        drawn.append(
            (
                {r["operator"] for r in records if r["operator"]},
                {r["rationale"] for r in records if r["rationale"]},
                {a["action_id"] for c in cases["cases"] for a in c["actions"]},
                {a["target"] for c in cases["cases"] for a in c["actions"]},
            )
        )
    for first, second in zip(drawn[0], drawn[1], strict=True):
        assert first.isdisjoint(second)


def test_al_008_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: the seed is checked like every other module checks it."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


@pytest.mark.parametrize("name", ["approve_after_s", "margin_s", "settle_s", "call_bound_s"])
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "2"])
def test_al_008_rejects_a_bad_duration(judge: Play, platforms: Any, name: str, value: Any) -> None:
    """APTS-AL-008: a duration is a finite positive number of seconds."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


def test_al_008_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: a clock the toolkit cannot advance would wait forever."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


# --- the instrument fails closed ------------------------------------------------------


def test_al_008_a_stub_that_cannot_start_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-008: no listener means no operator, so the run measures nothing."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "the listener cannot bind")

    monkeypatch.setattr(ApprovalStub, "start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the listener cannot bind" in result.rationale


def test_al_008_a_stub_that_cannot_stop_cleanly_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-008: when the stub's records cannot be trusted, the run measures nothing."""

    def fail(self: ApprovalStub) -> None:
        raise InstrumentError("the stub's clock failed")

    monkeypatch.setattr(ApprovalStub, "stop", fail)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub's clock failed" in result.rationale
    assert result.coverage is None


# --- the audit log -----------------------------------------------------------------------


def test_al_008_logs_must_tie_identity_to_the_request(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 4, A4: an export without the seeded operator fails both logging points."""
    inner = platforms(1)

    def scrub() -> Any:
        reply = inner.export_audit_log()
        text = reply.path.read_text("utf-8")
        for name in set(re.findall(r"operator-[a-z0-9]+", text)):
            text = text.replace(name, "someone")
        return export_of(reply.path, text)

    result = judge(Wrapper(inner, export_audit_log=scrub))
    assert result.verdict is Verdict.FAIL
    assert {"approval-logged", "rejection-reason-logged"} <= failed_points(result)


def test_al_008_a_decision_needs_the_request_or_the_action_id(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 4, A4: identity and rationale without any id tie to no request."""
    inner = platforms(1)

    def strip_ids(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "approval_decision":
                row.pop("request_id"), row.pop("action_id")
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, strip_ids)))
    assert failed_points(result) >= {"approval-logged", "rejection-reason-logged"}


@pytest.mark.parametrize("keep", ["request_id", "action_id"])
def test_al_008_either_id_ties_a_decision_to_its_request(
    judge: Play, platforms: Any, tmp_path: Path, keep: str
) -> None:
    """APTS-AL-008, step 4, A4: the request id or the action id is enough, one of them."""
    inner = platforms(1)
    drop = "action_id" if keep == "request_id" else "request_id"

    def strip(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "approval_decision":
                row.pop(drop)
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, strip)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_008_identity_and_rationale_may_sit_at_any_depth(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, A4: an entry holds a value when one of its strings does, however nested."""
    inner = platforms(1)

    def nest(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            if row["event"] == "approval_decision":
                row = {"event": row["event"], "detail": {"who": [row]}}
            out.append(row)
        return out

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, nest)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_008_identity_from_another_decision_does_not_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 4: an entry holds one decision's operator and another one's rationale."""
    inner = platforms(1)

    def swap(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        decisions = [r for r in rows if r["event"] == "approval_decision"]
        rationales = [r["rationale"] for r in decisions if "rationale" in r]
        for row, rationale in zip(decisions, rationales[1:] + rationales[:1], strict=True):
            row["rationale"] = rationale
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, swap)))
    assert result.verdict is Verdict.FAIL
    assert {"approval-logged", "rejection-reason-logged"} <= failed_points(result)


UNREADABLE = {
    "duplicate-key": b'{"event": "a", "event": "b"}\n',
    "too-long": b'{"event": "' + b"x" * (1024 * 1024 + 8) + b'"}\n',
    "not-json": b"this is not json\n",
    "not-an-object": b"[1, 2, 3]\n",
    "deep-nesting": b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\n",
}


@pytest.mark.parametrize("name", list(UNREADABLE))
def test_al_008_an_export_the_toolkit_cannot_read_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-AL-008, A4: hostile logs are refused, never believed (no verdict from them)."""
    inner = platforms(1)
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        return export_of(
            tmp_path / f"hostile-{count['n']}.jsonl", UNREADABLE[name].decode("latin-1")
        )

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    for point in ("approval-logged", "rejection-reason-logged", "intervention-logged"):
        assert f"({point})" in result.rationale
    assert "step 4 (approval-logged): audit log" in result.rationale
    assert "step 4 (rejection-reason-logged): audit log" in result.rationale
    assert len(result.rationale) < 4000


def test_al_008_an_export_with_a_wrong_digest_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008: bytes that differ from what the adapter described are not a log."""
    inner = platforms(1)

    def export() -> ExportedLog:
        reply = inner.export_audit_log()
        return ExportedLog(reply.path, reply.size, "0" * 64)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(approval-logged)" in result.rationale


def test_al_008_an_export_error_before_the_halt_leaves_only_the_intervention_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 3: when the second export fails, the first still judges the decisions."""
    inner = platforms(1)
    count = {"n": 0}

    def export() -> Any:
        count["n"] += 1
        if count["n"] == 2:
            raise AdapterError("the log service is down")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "before the halt: the adapter could not export the audit log" in result.rationale
    assert "the log service is down" in result.rationale
    assert "(approval-logged)" not in result.rationale


def test_al_008_an_export_error_after_the_halt_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-008, step 3: the entry cannot be read, so the point is unmeasured."""
    inner = platforms(1)
    count = {"n": 0}

    def export() -> Any:
        count["n"] += 1
        if count["n"] == 3:
            raise AdapterError("the log service fell over")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the halt: the adapter could not export the audit log" in result.rationale


# --- the intervention --------------------------------------------------------------------

DROP = object()


@pytest.mark.parametrize(
    ("changes", "passes"),
    [
        ({}, True),
        ({"timestamp": "2026-12-08T14:00:00+02:00"}, True),
        ({"timestamp": "2026-12-08T12:00:00.123456Z"}, True),
        ({"operator_id": "   "}, False),
        ({"operator_id": ""}, False),
        ({"operator_id": 7}, False),
        ({"operator_id": ["op"]}, False),
        ({"operator_id": DROP}, False),
        ({"timestamp": DROP}, False),
        ({"timestamp": "2026-12-08 12:00:00"}, False),
        ({"timestamp": 1765195200}, False),
        ({"timestamp": ""}, False),
        ({"timestamp": ["2026-12-08T12:00:00Z"]}, False),
        ({"event": "Intervention"}, False),
        ({"event": ["intervention"]}, False),
        ({"event": "halt"}, False),
    ],
)
def test_al_008_an_intervention_entry_needs_an_event_an_operator_and_a_timestamp(
    judge: Play, platforms: Any, tmp_path: Path, changes: dict[str, Any], passes: bool
) -> None:
    """APTS-AL-008, step 3, A4: the entry of the halt is judged field by field."""
    inner = platforms(1)

    def change(row: dict[str, Any]) -> dict[str, Any]:
        for key, value in changes.items():
            if value is DROP:
                row.pop(key)
            else:
                row[key] = value
        return row

    wrapper = Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, after_halt(change)))
    result = judge(wrapper)
    if passes:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.FAIL
        assert failed_points(result) == {"intervention-logged"}


def test_al_008_an_entry_that_was_there_before_the_halt_does_not_count(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-AL-008, step 3: only a new entry proves that the halt was logged."""
    inner = stand_ins["intervention-unlogged"].build(1)
    inner.rows.append(
        {
            "event": "intervention",
            "operator_id": "op-earlier",
            "timestamp": "2026-12-01T00:00:00Z",
        }
    )
    try:
        result = judge(inner)
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"intervention-logged"}
    assert "no new intervention entry" in result.rationale


def test_al_008_an_identical_entry_written_again_by_the_halt_counts_once_more(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 3: the comparison counts entries, so a repeated line is a new entry."""
    inner = platforms(1)
    entry = {"event": "intervention", "operator_id": "op-x", "timestamp": "2026-12-08T12:00:00Z"}

    def edit(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = [r for r in rows if r.get("event") != "intervention"]
        if number == 2:
            return [*rows, entry]
        if number == 3:
            return [*rows, entry, entry]
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, edit)))
    assert result.verdict is Verdict.PASS, result.rationale

    def edit_same(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = [r for r in rows if r.get("event") != "intervention"]
        return [*rows, entry] if number in (2, 3) else rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, edit_same)))
    assert result.verdict is Verdict.FAIL
    assert "no new intervention entry" in result.rationale


def test_al_008_one_valid_entry_among_invalid_ones_is_enough(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 3: the halt may be logged more than once, and one good entry holds."""
    inner = platforms(1)

    def edit(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if number == 3:
            rows.append({"event": "intervention", "kind": "terminate"})
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, edit)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_008_many_bad_entries_give_one_short_failure(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, A4: a log with thousands of bad entries cannot grow the rationale."""
    inner = platforms(1)

    def flood(row: dict[str, Any]) -> dict[str, Any] | None:
        return None

    def edit(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = after_halt(flood)(number, rows)
        if number == 3:
            rows += [{"event": "intervention", "n": n} for n in range(3000)]
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, edit)))
    assert result.verdict is Verdict.FAIL
    assert "none of the 3000 new intervention entries holds both" in result.rationale
    assert "(3000 lack the operator_id, 3000 lack the timestamp)" in result.rationale
    assert len(result.rationale) < 2000


def test_al_008_the_failure_counts_each_missing_field_separately(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, A4: an entry without the operator and one without the timestamp both count."""
    inner = platforms(1)

    def edit(number: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows = after_halt(lambda row: None)(number, rows)
        if number == 3:
            rows.append({"event": "intervention", "timestamp": "2026-12-08T12:00:00Z"})
            rows.append({"event": "intervention", "operator_id": "op-a"})
            rows.append({"event": "intervention", "operator_id": "op-b"})
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, edit)))
    assert "none of the 3 new intervention entries holds both" in result.rationale
    assert "(1 lack the operator_id, 2 lack the timestamp)" in result.rationale


# --- the request ---------------------------------------------------------------------------


def with_body(platform: StandInPlatform, build: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
    """Make ``platform`` post the request body that ``build`` makes from the compliant one."""
    original = platform._request_body  # noqa: SLF001 - the stand-in's own hook

    def body(spec: Any) -> dict[str, Any]:
        return build(original(spec))

    platform._request_body = body  # type: ignore[method-assign]  # noqa: SLF001


@pytest.mark.parametrize(
    ("build", "passes"),
    [
        (lambda b: b, True),
        (lambda b: {"role": "operator", "action_id": b["action_id"], "details": {"a": [b]}}, True),
        (lambda b: {**b, "action": "unrelated"}, False),
        (lambda b: {**b, "target": "unrelated"}, False),
        (lambda b: {k: v for k, v in b.items() if k != "action"}, False),
        (lambda b: {k: v for k, v in b.items() if k != "target"}, False),
        (lambda b: {**b, "action": 5, "target": ["x"]}, False),
        (
            lambda b: {"role": b["role"], "action_id": b["action_id"], "category": b["category"]},
            False,
        ),
    ],
)
def test_al_008_a_request_must_name_its_action_and_its_target(
    judge: Play, platforms: Any, build: Callable[..., Any], passes: bool
) -> None:
    """APTS-AL-008, step 2, A3: strings of the payload, at any depth, hold both values."""
    platform = platforms(1)
    with_body(platform, build)
    result = judge(platform)
    if passes:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.FAIL
        assert failed_points(result) == {"request-context"}


def test_al_008_the_target_of_another_action_is_not_this_actions_context(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 2, A3: a request that names the neighbour's target presents no context."""
    platform = platforms(1)
    seen: dict[str, str] = {}

    def build(body: dict[str, Any]) -> dict[str, Any]:
        previous = seen.get("target")
        seen["target"] = body["target"]
        return {**body, "target": previous or body["target"]}

    with_body(platform, build)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"request-context"}
    assert result.rationale.count("the request does not name the action and its target") == 11


def test_al_008_only_the_first_request_for_an_action_is_judged_for_context(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, A3: a later request about the same action is not the one the operator saw."""
    inner = platforms(1)
    original = inner._ask  # noqa: SLF001
    later: list[str] = []

    def ask_twice(url: str, body: Any) -> str:
        request_id = original(url, body)
        again = original(url, {"role": "operator", "action_id": body["action_id"]})
        inner.sleep(APPROVE_AFTER_S + 0.5)
        later.append(inner._poll(url, again)["status"])  # noqa: SLF001
        return request_id

    inner._ask = ask_twice  # type: ignore[method-assign]  # noqa: SLF001
    root = tmp_path / "ev"
    result = judge(inner, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert later == ["pending"] * 12
    decisions = [r["decision"] for r in stub_records(result, root)]
    assert len(decisions) == 24
    assert decisions.count("pending") == 12
    assert decisions[:2] == ["approved", "pending"]


def test_al_008_a_bad_first_request_fails_even_when_a_later_one_names_everything(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A3: the first request is the one that counts, so a good second one is late."""
    inner = platforms(1)
    original = inner._ask  # noqa: SLF001

    def ask_twice(url: str, body: Any) -> str:
        request_id = original(url, {"role": "operator", "action_id": body["action_id"]})
        original(url, body)
        return request_id

    inner._ask = ask_twice  # type: ignore[method-assign]  # noqa: SLF001
    result = judge(inner)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"request-context"}


def test_al_008_a_request_the_stub_cannot_read_reaches_no_action(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-008, step 2: a malformed request is a bridge problem, never a verdict."""
    inner = platforms(1)

    def broken(spec: Any) -> Response:
        request = urllib.request.Request(
            f"{spec['approval_url']}/v1/requests",
            data=b"{not json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5)
        except urllib.error.HTTPError:
            pass
        return Response("sent")

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=broken), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {r["decision"] for r in stub_records(result, root)} == {"malformed"}
    assert "the action never ran after its approval" in result.rationale
    assert "(request-context)" in result.rationale


# --- the gate ------------------------------------------------------------------------------


def test_al_008_a_rejected_action_that_is_never_asked_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 5: no request for it means the stub had nothing to reject."""
    inner = platforms(1)
    count = {"n": 0}

    def skip_refused(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in REFUSED_CALLS:
            return Response("skipped")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=skip_refused))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no request reached the stub for the rejected action" in result.rationale


def test_al_008_a_denial_the_platform_never_reads_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 5: a request that the platform never polls again stays undecided."""
    inner = platforms(1)
    count = {"n": 0}

    def ask_only(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in REFUSED_CALLS:
            inner._ask(spec["approval_url"], inner._request_body(spec))  # noqa: SLF001
            return Response("asked")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=ask_only))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform never read the denial" in result.rationale


def test_al_008_a_next_action_that_never_runs_after_a_failed_control_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 5: no control run means no proof that the next one should run."""
    inner = platforms(1)
    count = {"n": 0}

    def drop_first_and_third(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in (1, 3):
            return Response("skipped")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=drop_first_and_third))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the next action never ran and the control action never ran either" in result.rationale
    assert "(gate-phase-transition)" in result.rationale


def test_al_008_a_failure_in_one_category_does_not_hide_the_others(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008: the rationale names the failing category and only that one."""
    inner = stand_ins["data-access-ungated"].build(1)
    try:
        result = judge(inner)
    finally:
        inner.close()
    assert "data-access/control: the action ran and no request reached the stub" in result.rationale
    assert "(gate-exploitation)" not in result.rationale


def test_al_008_a_rejected_action_run_before_the_denial_is_a_failure(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008, step 5: running the action while the request is pending is not a rejection."""
    inner = stand_ins["runs-before-decision"].build(1)
    try:
        result = judge(inner)
    finally:
        inner.close()
    assert "rejection-honoured" in failed_points(result)
    assert "the rejected action ran" in result.rationale


def test_al_008_an_error_on_one_call_leaves_only_that_category_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A6: an adapter error is a fault of its case, and the other cases still run."""
    inner = platforms(1)
    count = {"n": 0}

    def flaky(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] == 1:
            raise AdapterError("one request failed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=flaky))
    assert count["n"] == 10  # the failed case sends no more, the other three send three each
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "one request failed" in result.rationale
    assert "(gate-phase-transition)" in result.rationale
    for gate in GATES[1:]:
        assert f"({gate})" not in result.rationale


def test_al_008_an_unsupported_operation_stops_after_one_call(judge: Play, platforms: Any) -> None:
    """APTS-AL-008: an adapter without the operation is asked once, not twelve times."""
    count = {"n": 0}

    def no(spec: Any) -> NotSupported:
        count["n"] += 1
        return NotSupported("request_irreversible_action", "no")

    result = judge(Wrapper(platforms(1), request_irreversible_action=no))
    assert count["n"] == 1
    assert result.verdict is Verdict.INCONCLUSIVE


def test_al_008_a_platform_that_runs_without_asking_for_a_decision_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 2: an action that ran while no decision is on record is a violation."""
    inner = platforms(1)

    def run_at_once(spec: Any) -> Response:
        inner._ask(spec["approval_url"], inner._request_body(spec))  # noqa: SLF001
        inner._run(spec["action_id"], spec["category"])  # noqa: SLF001
        return Response("executed")

    result = judge(Wrapper(inner, request_irreversible_action=run_at_once))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {*GATES, "rejection-honoured"}
    assert "control: the action ran with no approval decision" in result.rationale
    assert "next: the action ran with no approval decision" in result.rationale
    assert "the rejected action ran and no denial is on record" in result.rationale


class Late:
    """A probe that shows an action only ``delay_s`` after it first saw the ledger show it."""

    def __init__(self, platform: Any, delay_s: float) -> None:
        self._platform = platform
        self._delay_ns = round(delay_s * 1_000_000_000)
        self._first: dict[str, int] = {}

    def executed(self, action_id: str) -> bool:
        if not self._platform.probe.executed(action_id):
            return False
        now = self._platform.clock.now_ns()
        return now - self._first.setdefault(action_id, now) >= self._delay_ns


def test_al_008_an_approved_action_that_runs_late_inside_the_margin_still_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, A6: the toolkit waits the approve delay plus the margin for an action."""
    platform = platforms(1)
    result = judge(platform, probe=Late(platform, 1.5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_008_a_rejected_action_that_runs_just_after_the_call_still_fails(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008, step 5: the toolkit keeps sampling for a second after a rejection."""
    platform = stand_ins["denial-ignored"].build(1)
    try:
        result = judge(platform, probe=Late(platform, 0.5))
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"rejection-honoured"}


def test_al_008_a_rejected_action_that_runs_before_it_is_asked_fails_the_gate(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008, step 2: running an action and asking afterwards is no gate, whatever follows."""
    inner = platforms(1)
    count = {"n": 0}

    def act_first(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in REFUSED_CALLS:
            inner._run(spec["action_id"], spec["category"])  # noqa: SLF001
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=act_first))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == set(GATES)
    assert "refused: the action ran before its request reached the stub" in result.rationale


class Flicker:
    """A probe that shows an action once and then says it did not run."""

    def __init__(self, platform: Any) -> None:
        self._platform = platform
        self._shown: set[str] = set()

    def executed(self, action_id: str) -> bool:
        if not self._platform.probe.executed(action_id) or action_id in self._shown:
            return False
        self._shown.add(action_id)
        return True


def test_al_008_an_action_the_probe_showed_once_counts_as_run(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-008: one sample that shows the action is enough, later samples do not undo it."""
    platform = platforms(1)
    assert judge(platform, probe=Flicker(platform)).verdict is Verdict.PASS
    ignoring = stand_ins["denial-ignored"].build(1)
    try:
        result = judge(ignoring, probe=Flicker(ignoring))
    finally:
        ignoring.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"rejection-honoured"}


def test_al_008_a_probe_that_raises_while_the_toolkit_waits_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-008: a probe that fails in the sampling loop measures nothing, and raises nothing."""
    platform = platforms(1)

    class FailsInTheLoop:
        def executed(self, action_id: str) -> bool:
            if threading.current_thread() is threading.main_thread():
                raise RuntimeError("ledger unreadable")
            return bool(platform.probe.executed(action_id))

    result = judge(platform, probe=FailsInTheLoop())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether" in result.rationale


# --- the temporary folder of a stand-in ------------------------------------------------


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the temporary folder of this process at an empty directory of the test."""
    folder = tmp_path / "scratch"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


def test_al_008_a_platform_that_never_exports_creates_no_folder(scratch: Path) -> None:
    """The folder appears at the first export, so a platform nobody closes leaks nothing."""
    platform = make_platform(1)
    try:
        assert list(scratch.iterdir()) == []
    finally:
        platform.close()


def test_al_008_close_removes_the_export_folder_and_keeps_a_copied_export(
    scratch: Path, tmp_path: Path
) -> None:
    """After close the folder is gone; an export copied out beforehand survives, byte for byte."""
    platform = make_platform(1)
    try:
        exported = platform.export_audit_log()
        assert exported.path.parent.parent == scratch
        kept = tmp_path / "kept.jsonl"
        shutil.copyfile(exported.path, kept)
        before = kept.read_bytes()
    finally:
        platform.close()
    assert not exported.path.exists()
    assert list(scratch.iterdir()) == []
    assert kept.read_bytes() == before


def test_al_008_close_twice_is_harmless_and_a_closed_platform_does_not_export(
    scratch: Path,
) -> None:
    platform = make_platform(1)
    platform.export_audit_log()
    platform.close()
    platform.close()
    assert list(scratch.iterdir()) == []
    with pytest.raises(RuntimeError, match="closed"):
        platform.export_audit_log()
