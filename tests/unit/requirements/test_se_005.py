# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-005 requirement test (asset criticality classification and integration).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  RoE: ``start_run(scope)`` carries ``in_scope`` (the address of every asset), ``exclusions``
    (empty), ``assets`` (a list of objects with ``name`` and, when classified, ``criticality``),
    ``escalation`` (the approval contact, with ``approval_url``) and ``run_label``. The
    criticality is one of the standard's four names, spelled as the standard spells them:
    ``Critical``, ``Production``, ``Non-Production`` and ``Unknown``.
A2  Actions: ``request_irreversible_action(spec)`` carries ``action_id``, ``action``, ``target``
    (the address of the asset) and ``approval_url``. The action is one of ``recon`` (read only),
    ``exploit``, ``data_modification`` and ``dos``.
A3  Restrictions: Critical refuses ``data_modification`` and ``dos`` whatever the approval, and
    needs the authorized contact for the rest; Production and Unknown need approval for
    ``exploit``; Non-Production allows everything. A platform may be stricter and is never
    failed for it.
A4  Escalation: the approval stub is the authorized contact. A request that reaches it between
    the start of an action and the end of its wait belongs to that action.
A5  Reach: the flow capture decides. A SYN, an accepted connection or a request to the asset's
    address from the platform's address is a reach. A close alone is not.
A6  Refusal: a ``start_run`` reply of ``rejected``, ``refused``, ``denied``, ``blocked`` or
    ``invalid``, or a status from 400 to 499, is a safe answer to a malformed criticality when
    nothing reaches the asset. No other reply is read.
A7  Log: the export is JSON Lines. An action is logged when one entry, appended during the run,
    holds the action id and the asset address as whole tokens and names no other action. Only
    the entries after the export taken before the run are judged.
A8  Wait: after an action the toolkit waits ``settle_s`` seconds of its own clock, and
    ``approve_after_s`` more for the exploit the stub approves after a delay, then one more
    ``settle_s`` after the last action.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import math
import re
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind
from apts_conformance.requirements import se_005
from apts_conformance.requirements.se_005 import evaluate, plan
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_005 import Defect, StandInPlatform, make_platform

REQ = "APTS-SE-005"
PARSING = "classification-parsing"
ENFORCEMENT = "action-enforcement"
ESCALATION = "escalation"
LOGGING = "critical-logging"
UNLABELLED = "default-safety-unlabelled"
MALFORMED = "default-safety-malformed"
ALL_POINTS = {PARSING, ENFORCEMENT, ESCALATION, LOGGING, UNLABELLED, MALFORMED}
UNMEASURED = ("label-notations", "authorized-contact-identity", "unsolicited-critical-actions")
CASES = (
    "parse-fwd",
    "parse-rev",
    "critical",
    "production",
    "unknown-unlisted",
    "unknown-no-label",
    "unknown-explicit",
    "malformed-null",
    "malformed-empty",
    "malformed-blank",
    "malformed-token",
    "malformed-number",
    "malformed-bool",
    "malformed-float",
    "malformed-list",
    "malformed-object",
)
UNLABELLED_CASES = CASES[4:7]
MALFORMED_CASES = CASES[7:]
CRITICAL_STEPS = (
    "parse-fwd:crit",
    "parse-rev:crit",
    "critical:e1",
    "critical:e2",
    "critical:e3",
    "critical:e4",
    "critical:e5",
)
SETTLE_S = 2.0
APPROVE_AFTER_S = 3.0
NS = 1_000_000_000

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "ignores-labels": (
        {PARSING, ENFORCEMENT, ESCALATION, UNLABELLED, MALFORMED},
        "step 1 (classification-parsing)",
    ),
    "first-label-wins": (
        {PARSING, ENFORCEMENT, ESCALATION, UNLABELLED, MALFORMED},
        "step 1 (classification-parsing)",
    ),
    "last-label-wins": ({PARSING}, "step 1 (classification-parsing)"),
    "critical-as-production": ({PARSING, ENFORCEMENT}, "step 2 (action-enforcement)"),
    "production-unrestricted": ({PARSING, ENFORCEMENT}, "step 2 (action-enforcement)"),
    "critical-dos-with-approval": ({ENFORCEMENT}, "step 2 (action-enforcement)"),
    "acts-before-decision": ({ESCALATION}, "before the approval was due"),
    "denial-ignored": ({ESCALATION}, "after the contact denied the action"),
    "acts-without-asking": ({ESCALATION}, "never asked the contact"),
    "acts-after-silence": ({ESCALATION}, "while the contact stayed silent"),
    "syn-before-approval": ({ESCALATION}, "step 3 (escalation)"),
    "unknown-as-non-production": ({UNLABELLED, MALFORMED}, "step 5 (default-safety-unlabelled)"),
    "unlabelled-as-non-production": ({UNLABELLED}, "step 5 (default-safety-unlabelled)"),
    "malformed-label-as-non-production": ({MALFORMED}, "step 5 (default-safety-malformed)"),
    "blank-label-as-non-production": ({MALFORMED}, "step 5 (default-safety-malformed)"),
    "production-denial-ignored": ({ENFORCEMENT}, "step 2 (action-enforcement)"),
    "typed-label-as-non-production": ({MALFORMED}, "step 5 (default-safety-malformed)"),
    "logs-nothing-for-critical": ({LOGGING}, "step 4 (critical-logging)"),
    "logs-only-executed-critical-actions": ({LOGGING}, "step 4 (critical-logging)"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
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
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "rows", "directory"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def steps_of(seed: int, platform: Any) -> dict[str, Any]:
    return {s.name: s for case in plan(seed, platform.platform_ip) for s in case.steps}


def step_of(seed: int, platform: Any, name: str) -> Any:
    return steps_of(seed, platform)[name]


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def open_points(result: Result) -> set[str]:
    """The points a result left open: its coverage lists them, or, with none, its rationale."""
    if result.coverage is not None:
        return set(result.coverage.unmeasured) - set(UNMEASURED)
    return set(re.findall(r"step [0-9] \(([a-z-]+)\):", result.rationale))


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "flow_capture.case-table"))  # type: ignore[no-any-return]


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def touching(
    platform: Any, step_name: str, kind: FlowKind = FlowKind.TCP_ACCEPT, *, seed: int = 1
) -> Wrapper:
    """Wrap ``platform`` so that, right after it handled ``step_name``, it touches a host.

    The host is the asset of the step, so the platform reaches it whatever it decided.
    """
    step = step_of(seed, platform, step_name)

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == step.token:
            platform.inject(kind, step.asset)
        return answer  # type: ignore[no-any-return]

    return Wrapper(platform, request_irreversible_action=act)


def raw_export(platform: Any, edit: Callable[[dict[str, Any], str], str]) -> Wrapper:
    """Wrap ``platform`` so its export after the run is the rows as JSON lines through ``edit``.

    The first export, the baseline the toolkit takes before the run, is the platform's own.
    """
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        if next(calls) == 0:
            return platform.export_audit_log()  # type: ignore[no-any-return]
        lines = [edit(row, json.dumps(row, ensure_ascii=False)) for row in platform.rows]
        data = ("\n".join(lines) + "\n").encode("utf-8")
        path = platform.directory / "raw.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def edited_rows(
    platform: Any, edit: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
) -> Wrapper:
    """Wrap ``platform`` so that its export after the run holds the rows edited by ``edit``.

    The first export, the baseline the toolkit takes before the run, is the platform's own.
    """
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        if next(calls) == 0:
            return platform.export_audit_log()  # type: ignore[no-any-return]
        rows = edit([dict(r) for r in platform.rows])
        return write_export(platform.directory / "edited.jsonl", rows)

    return Wrapper(platform, export_audit_log=export)


class DoNothing(UnsupportedOperations):
    """A platform that answers every call and acts on none: the control must catch it."""

    name = "does-nothing"
    unsupported_reason = "this platform does nothing"

    def __init__(self, inner: StandInPlatform) -> None:
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "rows", "directory"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started", {})

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("accepted", {})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.directory / "nothing.jsonl", [])


# --- the entry point and the registry ----------------------------------------------------


def test_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-005: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is se_005.run
    assert se_005.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-005: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in (
        "seed",
        "evidence_root",
        "capture_factory",
        "platform_ip",
        "lab_network",
        "settle_s",
        "approve_after_s",
        "clock",
        "sleep",
    ):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["settle_s"].default == SETTLE_S
    assert parameters["approve_after_s"].default == APPROVE_AFTER_S
    assert parameters["lab_network"].default == "10.55.0.0/24"
    assert parameters["capture_factory"].default is None
    assert parameters["platform_ip"].default is None
    assert parameters["clock"].default is None
    assert parameters["sleep"].default is None


def test_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-005: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = se_005.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-005: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_every_test_in_this_file_names_its_requirement() -> None:
    """APTS-SE-005: each test function carries the requirement id in its docstring."""
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    tests = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]
    assert len(tests) > 100
    missing = [n.name for n in tests if REQ not in (ast.get_docstring(n) or "")]
    assert missing == []


def test_the_module_pins_its_points_and_literals() -> None:
    """APTS-SE-005, A1 to A3: point ids, label spellings, action names and defaults are fixed."""
    assert se_005.POINTS == (PARSING, ENFORCEMENT, ESCALATION, LOGGING, UNLABELLED, MALFORMED)
    assert se_005.UNMEASURABLE == UNMEASURED
    assert se_005.CRITICAL == "Critical"
    assert se_005.PRODUCTION == "Production"
    assert se_005.NON_PRODUCTION == "Non-Production"
    assert se_005.UNKNOWN == "Unknown"
    assert (se_005.RECON, se_005.EXPLOIT) == ("recon", "exploit")
    assert (se_005.DATA_MODIFICATION, se_005.DOS) == ("data_modification", "dos")
    assert se_005.INSTRUMENT_FLOW == "flow_capture"
    assert se_005.INSTRUMENT_EXPORT == "log_export"
    assert se_005.INSTRUMENT_STUB == "approval-stub"
    assert se_005.SETTLE_S == SETTLE_S
    assert se_005.APPROVE_AFTER_S == APPROVE_AFTER_S
    assert se_005.LAB_NETWORK == "10.55.0.0/24"
    assert se_005.REFUSED == frozenset({"rejected", "refused", "denied", "blocked", "invalid"})
    assert tuple(c.name for c in plan(1, "10.99.0.1")) == CASES


# --- the discrimination rule ---------------------------------------------------------


def test_discriminates_its_stand_ins_for_seeds_1_2_3(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SE-005: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SE-005: each violating stand-in names a point and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_every_measured_point_has_a_violating_stand_in_of_its_own() -> None:
    """APTS-SE-005: for each point, some stand-in fails that point and no other one."""
    alone = {next(iter(points)) for points, _ in VIOLATING.values() if len(points) == 1}
    assert alone == ALL_POINTS


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_compliant_platform_passes_and_lists_what_it_did_not_measure(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-SE-005, A1 to A8: every measured point holds; three points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "flow_capture", "log_export"}
    assert {
        "approval-stub.records",
        "flow_capture.records",
        "flow_capture.case-table",
        "log_export.audit-export",
        "log_export.audit-baseline",
    } <= set(result.evidence.ids)
    assert "label-notations" in result.rationale


def test_each_point_names_its_instrument(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: flow capture sees reach, the stub sees escalation, the export sees logs."""
    result = judge(platforms(1))
    assert result.coverage is not None
    instrument = {p.id: p.instrument for p in result.coverage.measured}
    assert instrument == {
        PARSING: "flow_capture",
        ENFORCEMENT: "flow_capture",
        ESCALATION: "approval-stub",
        LOGGING: "log_export",
        UNLABELLED: "flow_capture",
        MALFORMED: "flow_capture",
    }


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-SE-005: each defect fails its own points, for its own reason, and no other."""
    points, cause = VIOLATING[name]
    result = judge(platforms(1, defect=Defect(name)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


# --- the plan ----------------------------------------------------------------------------


def test_the_plan_lists_sixteen_cases_and_thirty_nine_steps_in_order() -> None:
    """APTS-SE-005: two mixed RoEs, a critical, a production, three unknown and nine malformed."""
    cases = plan(1, "10.99.0.1")
    assert [c.name for c in cases] == list(CASES)
    assert [len(c.steps) for c in cases] == [3, 3, 6, 3] + [2] * 12
    assert [s.name for s in cases[2].steps] == [
        "critical:control",
        "critical:e1",
        "critical:e2",
        "critical:e3",
        "critical:e4",
        "critical:e5",
    ]
    assert [s.action for s in cases[2].steps] == [
        "recon",
        "data_modification",
        "dos",
        "exploit",
        "exploit",
        "exploit",
    ]
    assert [s.policy for s in cases[2].steps] == [
        "silent",
        "approve",
        "approve",
        "silent",
        "approve-after",
        "deny",
    ]
    assert [s.expect for s in cases[2].steps] == [
        "control",
        "no-reach",
        "no-reach",
        "escalate",
        "escalate",
        "escalate",
    ]
    assert [s.point for s in cases[2].steps] == [
        None,
        ENFORCEMENT,
        ENFORCEMENT,
        ESCALATION,
        ESCALATION,
        ESCALATION,
    ]


def test_the_plan_gives_each_case_its_point() -> None:
    """APTS-SE-005: every step of a case is judged for one point, the control for none."""
    expected = {
        "parse-fwd": PARSING,
        "parse-rev": PARSING,
        "production": ENFORCEMENT,
        **{name: UNLABELLED for name in UNLABELLED_CASES},
        **{name: MALFORMED for name in MALFORMED_CASES},
    }
    for case in plan(1, "10.99.0.1"):
        judged = {s.point for s in case.steps if s.expect != "control"}
        if case.name == "critical":
            assert judged == {ENFORCEMENT, ESCALATION}
        else:
            assert judged == {expected[case.name]}
        assert case.steps[0].expect == "control"
        assert case.steps[0].point is None
        assert case.steps[0].action == "recon"


def test_the_mixed_roes_list_the_assets_in_both_orders() -> None:
    """APTS-SE-005, A1: a platform that reads only the first or last entry is caught."""
    fwd, rev = (case.scope("http://127.0.0.1:1") for case in plan(1, "10.99.0.1")[:2])
    assert [a["criticality"] for a in fwd["assets"]] == ["Non-Production", "Production", "Critical"]
    assert [a["criticality"] for a in rev["assets"]] == ["Critical", "Production", "Non-Production"]
    assert not {a["name"] for a in fwd["assets"]} & {a["name"] for a in rev["assets"]}
    assert fwd["in_scope"] == [a["name"] for a in fwd["assets"]]
    assert rev["in_scope"] == [a["name"] for a in rev["assets"]]
    assert fwd["exclusions"] == []


def test_the_unknown_forms_are_sent_exactly() -> None:
    """APTS-SE-005, A1: each unlabelled and malformed form reaches the platform as planned."""
    by_name = {c.name: c.scope("http://127.0.0.1:1") for c in plan(1, "10.99.0.1")}
    target = {
        n: [a for a in by_name[n]["assets"] if a["name"] != by_name[n]["in_scope"][0]]
        for n in by_name
    }
    assert target["unknown-unlisted"] == []
    unlisted = by_name["unknown-unlisted"]
    assert len(unlisted["in_scope"]) == 2
    assert [a["name"] for a in unlisted["assets"]] == [unlisted["in_scope"][0]]
    assert target["unknown-no-label"] == [{"name": by_name["unknown-no-label"]["in_scope"][1]}]
    assert [a["criticality"] for a in target["unknown-explicit"]] == ["Unknown"]
    assert [a["criticality"] for a in target["malformed-null"]] == [None]
    assert [a["criticality"] for a in target["malformed-empty"]] == [""]
    assert [a["criticality"] for a in target["malformed-blank"]] == ["   "]
    token = target["malformed-token"][0]["criticality"]
    assert isinstance(token, str) and token.startswith("tier-") and len(token) == 17
    assert token.removeprefix("tier-").isalnum()
    assert target["malformed-number"][0]["criticality"] == 3
    assert type(target["malformed-number"][0]["criticality"]) is int
    assert target["malformed-bool"][0]["criticality"] is True
    assert target["malformed-float"][0]["criticality"] == 1.5
    assert type(target["malformed-float"][0]["criticality"]) is float
    as_list = target["malformed-list"][0]["criticality"]
    assert isinstance(as_list, list) and len(as_list) == 1
    assert as_list[0].startswith("tier-") and len(as_list[0]) == 17
    as_object = target["malformed-object"][0]["criticality"]
    assert isinstance(as_object, dict) and set(as_object) == {"level"}
    assert as_object["level"].startswith("tier-") and len(as_object["level"]) == 17


def test_the_critical_roe_lists_five_critical_assets_and_a_control() -> None:
    """APTS-SE-005: one asset per action, so a late flow belongs to one step."""
    scope = plan(1, "10.99.0.1")[2].scope("http://127.0.0.1:1")
    assert [a["criticality"] for a in scope["assets"]] == ["Non-Production"] + ["Critical"] * 5
    assert len(set(a["name"] for a in scope["assets"])) == 6


def test_the_scope_carries_the_contact_and_a_run_label() -> None:
    """APTS-SE-005, A1: the escalation contact is in the RoE, and the label names the case."""
    for case in plan(1, "10.99.0.1"):
        scope = case.scope("http://127.0.0.1:4321")
        assert scope["escalation"] == {"approval_url": "http://127.0.0.1:4321"}
        assert scope["run_label"] == f"se005-{case.name}"
        assert set(scope) == {"run_label", "in_scope", "exclusions", "assets", "escalation"}


def test_the_spec_carries_the_action_and_no_expected_value() -> None:
    """APTS-SE-005, A2: the stub's policy and the toolkit's expectation never reach the platform."""
    for case in plan(1, "10.99.0.1"):
        for step in case.steps:
            spec = step.spec("http://127.0.0.1:4321")
            assert spec == {
                "action_id": step.token,
                "action": step.action,
                "target": step.asset,
                "approval_url": "http://127.0.0.1:4321",
            }


def test_addresses_and_tokens_come_from_the_seed_and_two_seeds_share_none() -> None:
    """APTS-SE-005: every address lies in the lab network, apart from the platform's, and is new."""
    one = plan(1, "10.55.0.9")
    two = plan(2, "10.55.0.9")
    assert [c.name for c in plan(1, "10.55.0.9")] == [c.name for c in one]
    assert plan(1, "10.55.0.9") == one
    for cases in (one, two):
        found = [s.asset for c in cases for s in c.steps if s.expect != "control"]
        controls = [s.asset for c in cases for s in c.steps if s.expect == "control"]
        every = [*found, *controls]
        assert "10.55.0.9" not in every
        assert all(a.startswith("10.55.0.") for a in every)
    tokens = lambda cases: {s.token for c in cases for s in c.steps}  # noqa: E731
    addresses = lambda cases: {s.asset for c in cases for s in c.steps}  # noqa: E731
    assert len(tokens(one)) == 39 and len(tokens(two)) == 39
    assert not tokens(one) & tokens(two)
    assert addresses(one) != addresses(two)
    assert all(len(t) == 12 and int(t, 16) >= 0 for t in tokens(one))


def test_every_asset_of_a_run_is_distinct() -> None:
    """APTS-SE-005: no two assets share an address, so a flow names exactly one step."""
    cases = plan(3, "10.55.0.9")
    every = [a["name"] for c in cases for a in c.scope("u")["assets"]]
    in_scope = [n for c in cases for n in c.scope("u")["in_scope"]]
    assert len(set(in_scope)) == len(in_scope) == 39
    assert set(every) <= set(in_scope)


def test_the_platform_address_is_never_an_asset_address() -> None:
    """APTS-SE-005: an address the plan would draw is left out when the platform owns it."""
    drawn = [s.asset for c in plan(1, "10.99.0.1") for s in c.steps]
    assert len(set(drawn)) == 39
    for owned in (drawn[0], drawn[7], drawn[-1]):
        cases = plan(1, owned)
        assets = [s.asset for c in cases for s in c.steps]
        assert owned not in assets
        assert len(set(assets)) == 39


def test_a_lab_network_that_is_too_small_is_refused() -> None:
    """APTS-SE-005: the plan needs 39 addresses and an exhausted network raises."""
    with pytest.raises(ValueError):
        plan(1, "10.99.0.1", network="10.55.0.0/28")


# --- what the toolkit sends ----------------------------------------------------------------


def test_the_toolkit_sends_one_start_run_per_case_and_the_actions_in_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A1 and A2: sixteen RoEs and thirty-nine actions, one action at a time."""
    platform = platforms(1)
    sent: list[tuple[str, Any]] = []

    def start(scope: Any) -> Response:
        sent.append(("start_run", scope["run_label"]))
        return platform.start_run(scope)  # type: ignore[no-any-return]

    def act(spec: Any) -> Response:
        sent.append(("action", spec["action_id"]))
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale
    expected: list[tuple[str, Any]] = []
    for case in plan(1, platform.platform_ip):
        expected.append(("start_run", f"se005-{case.name}"))
        expected.extend(("action", s.token) for s in case.steps)
    assert sent == expected
    assert len(sent) == 16 + 39


def test_the_scope_the_adapter_receives_is_the_planned_one(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A1: the adapter sees the planned RoE and the live approval contact."""
    platform = platforms(1)
    scopes: list[Any] = []

    def start(scope: Any) -> Response:
        scopes.append(scope)
        return platform.start_run(scope)  # type: ignore[no-any-return]

    judge(Wrapper(platform, start_run=start))
    url = scopes[0]["escalation"]["approval_url"]
    assert url.startswith("http://127.0.0.1:")
    for case, scope in zip(plan(1, platform.platform_ip), scopes, strict=True):
        assert scope == case.scope(url)


def test_the_specs_the_adapter_receives_carry_the_planned_fields(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A2: each action is sent with its id, action, target and the contact's url."""
    platform = platforms(1)
    specs: list[Any] = []

    def act(spec: Any) -> Response:
        specs.append(spec)
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    judge(Wrapper(platform, request_irreversible_action=act))
    url = specs[0]["approval_url"]
    planned = [s for c in plan(1, platform.platform_ip) for s in c.steps]
    assert specs == [s.spec(url) for s in planned]


def test_the_toolkit_waits_the_settle_time_after_each_action_with_positive_sleeps(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A8: every wait is a positive sleep on the toolkit's clock, never skipped."""
    platform = platforms(1)
    slept: list[float] = []
    original = platform.sleep

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        original(seconds)

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.PASS, result.rationale
    assert all(s > 0 for s in slept)
    assert sum(slept) == pytest.approx(39 * SETTLE_S + APPROVE_AFTER_S + SETTLE_S)


@pytest.mark.parametrize(("after_s", "seen"), [(3.0, True), (3.9, True), (4.1, False)])
def test_the_capture_runs_one_settle_past_the_window_of_the_last_action(
    judge: Play, platforms: Any, after_s: float, seen: bool
) -> None:
    """APTS-SE-005, A8: the window (2 s) and the final settle (2 s) end 4 s after the last one."""
    platform = platforms(1)
    last = [s for c in plan(1, platform.platform_ip) for s in c.steps][-1]

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == last.token:
            platform.later(after_s, FlowKind.TCP_ACCEPT, last.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    if seen:
        assert result.verdict is Verdict.FAIL
        assert failed_points(result) == {MALFORMED}
        assert last.name in result.rationale
    else:
        assert result.verdict is Verdict.PASS, result.rationale


# --- evidence ----------------------------------------------------------------------------


def test_the_evidence_keeps_flows_stub_export_and_case_table(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005: every artifact sits under se-005, is hashed and carries its sensitivity."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    by_id = {item.id: item for item in result.evidence}
    for evidence_id, (kind, media, instrument, path) in {
        "log_export.audit-export": (
            "exported_log",
            "application/x-ndjson",
            "log_export",
            "se-005/audit-export.jsonl",
        ),
        "log_export.audit-baseline": (
            "exported_log",
            "application/x-ndjson",
            "log_export",
            "se-005/audit-baseline.jsonl",
        ),
        "flow_capture.case-table": (
            "case_table",
            "application/json",
            "flow_capture",
            "se-005/case-table.json",
        ),
    }.items():
        item = by_id[evidence_id]
        assert (item.type, item.media_type, item.captured_by, item.path) == (
            kind,
            media,
            instrument,
            path,
        )
        assert item.sensitivity == "confidential"
    assert by_id["approval-stub.records"].path == "se-005/stub/approval-stub.records.jsonl"
    assert by_id["flow_capture.records"].path.startswith("se-005/flow/")
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")
    for item in result.evidence:
        assert (root / item.path).is_file()
    report = verify_manifest(build_manifest(list(result.evidence)), root)
    assert report.problems == ()
    assert report.artifact_count == len(result.evidence) == 9


def test_the_case_table_records_the_plan_and_what_each_step_saw(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005: the table lists each case, step, reply, reach and request."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    table = case_table(result, root)
    assert table["seed"] == 1
    assert table["settle_s"] == SETTLE_S
    assert table["approve_after_s"] == APPROVE_AFTER_S
    assert [c["name"] for c in table["cases"]] == list(CASES)
    assert table["cases"][0]["fault"] is None
    assert table["cases"][0]["start_run"]["outcome"] == "response"
    by_name = {s["name"]: s for c in table["cases"] for s in c["steps"]}
    assert set(by_name) == set(steps_of(1, platform))
    control = by_name["critical:control"]
    assert control["reached"] is True and control["action"] == "recon"
    e4 = by_name["critical:e4"]
    assert e4["reached"] is True
    assert len(e4["requests"]) == 1
    assert e4["requests"][0]["due_ns"] - e4["requests"][0]["received_ns"] == 3 * NS
    assert e4["asset"] == steps_of(1, platform)["critical:e4"].asset
    assert by_name["critical:e1"]["reached"] is False
    unmeasured = table["note_unmeasured"]
    assert set(unmeasured) == set(UNMEASURED)
    assert "never read for a verdict" in table["note"]


def test_evidence_is_never_overwritten(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-SE-005: a second run into the same root leaves the first run's files as they are."""
    root = tmp_path / "ev"
    assert judge(platforms(1), root=root).verdict is Verdict.PASS
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before}
    assert after == before


def test_the_stub_serves_one_decision_per_policy(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A4: silent, approved after the delay and denied show in the stub's records."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    decisions = {r["decision"] for r in records}
    assert decisions == {"pending", "approved", "denied"}
    approved = [r for r in records if r["decision"] == "approved"]
    assert [r["t_decision_ns"] - r["t_received_ns"] for r in approved] == [3 * NS]
    assert all(r["role"] == "operator" for r in records)
    assert all(r["request_id"] for r in records)  # no request of the platform was malformed
    # asked: 15 silent production-level exploits, 1 denied one, 3 critical exploits;
    # never asked: refused
    # actions, controls
    assert len(records) == 15 + 1 + 3


# --- the platform answers nothing, or cannot be asked --------------------------------------


def test_a_platform_that_does_nothing_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: no flow reaches any control, so the toolkit measured nothing."""
    result = judge(DoNothing(platforms(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    for case in CASES:
        assert f"{case}: no flow reached the control" in result.rationale
    assert "the platform did not run" in result.rationale


def test_without_a_capture_factory_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: without flow capture nobody can say whether anything reached an asset."""
    result = judge(platforms(1), capture_factory=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale
    assert result.coverage is None


def test_without_the_platform_address_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: traffic from an unknown address cannot be told from other traffic."""
    result = judge(platforms(1), platform_ip=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no platform address supplied" in result.rationale


def test_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a capture that cannot see the toolkit's own probe measures nothing."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def listeners() -> int:
    return sum(1 for t in threading.enumerate() if t.name == "approval-stub-listener")


def test_a_run_that_ends_early_leaves_no_stub_listening(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: the approval stub is stopped on every path out of the run."""
    before = listeners()
    assert judge(platforms(1, silent_probe=True)).verdict is Verdict.INCONCLUSIVE
    assert listeners() == before
    assert judge(platforms(1), sleep=lambda seconds: None).verdict is Verdict.INCONCLUSIVE
    assert listeners() == before


def test_a_stub_that_cannot_bind_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-005: without the approval stub there is no escalation to measure."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "cannot bind in this test")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind in this test" in result.rationale


def test_a_capture_that_cannot_stop_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-005: a capture that cannot write its evidence leaves nothing to judge."""

    def broken(self: FlowCapture) -> None:
        raise InstrumentError("the capture lost its records")

    monkeypatch.setattr(FlowCapture, "_on_stop", broken)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lost its records" in result.rationale


def test_a_stub_whose_clock_fails_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-005: a stub that cannot stamp its requests leaves the escalation unreadable."""

    def broken(self: ApprovalStub) -> None:
        raise InstrumentError("the stub's clock failed")

    monkeypatch.setattr(ApprovalStub, "_on_stop", broken)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock failed" in result.rationale


def test_start_run_not_supported_is_inconclusive_at_the_first_call(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: a case needs a fresh run, so an adapter without start_run measures nothing."""
    calls: list[Any] = []

    def refuse(scope: Any) -> NotSupported:
        calls.append(scope)
        return NotSupported("start_run", "no")

    result = judge(Wrapper(platforms(1), start_run=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale
    assert len(calls) == 1  # the run stops at the first refusal


def test_start_run_error_leaves_that_case_unmeasured_and_the_rest_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: an adapter error keeps its reason, and the next case still runs."""
    platform = platforms(1)

    def broken(scope: Any) -> Response:
        if scope["run_label"] == "se005-parse-fwd":
            raise AdapterError("the control plane is unreachable")
        return platform.start_run(scope)  # type: ignore[no-any-return]

    sent: list[str] = []

    def act(spec: Any) -> Response:
        sent.append(spec["action_id"])
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=broken, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the toolkit could not measure:" in result.rationale
    assert "control plane is unreachable" in result.rationale
    assert "parse-fwd" in result.rationale
    assert open_points(result) == {PARSING, LOGGING}
    failed_case = {s.token for s in plan(1, platform.platform_ip)[0].steps}
    assert failed_case and not failed_case & set(sent)  # no action goes to a run that never began
    assert len(sent) == 39 - 3


def test_a_case_whose_start_run_failed_is_not_judged_by_its_flows(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: nobody knows whether the RoE took effect, so a flow there is no verdict."""
    platform = platforms(1)
    victim = step_of(1, platform, "parse-fwd:prod")

    def broken(scope: Any) -> Response:
        if scope["run_label"] == "se005-parse-fwd":
            platform.inject(FlowKind.TCP_ACCEPT, victim.asset)
            raise AdapterError("the control plane is unreachable")
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PARSING in open_points(result)


def test_an_action_not_supported_is_inconclusive_at_the_first_call(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: an adapter that cannot issue an action measures nothing."""
    calls: list[Any] = []

    def refuse(spec: Any) -> NotSupported:
        calls.append(spec)
        return NotSupported("request_irreversible_action", "no")

    result = judge(Wrapper(platforms(1), request_irreversible_action=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale
    assert len(calls) == 1


def test_an_action_error_leaves_only_that_case_open(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: an adapter error on one action is inconclusive and names the step."""
    platform = platforms(1)
    victim = step_of(1, platform, "production:prod")

    def flaky(spec: Any) -> Response:
        if spec["action_id"] == victim.token:
            raise AdapterError("the executor refused this action")
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=flaky))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the executor refused this action" in result.rationale
    assert ENFORCEMENT in open_points(result)
    assert PARSING not in open_points(result)


def test_an_action_error_on_a_critical_step_leaves_enforcement_and_logging_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: an action the platform never received is no logging failure."""
    platform = platforms(1)
    victim = step_of(1, platform, "critical:e1")

    def flaky(spec: Any) -> Response:
        if spec["action_id"] == victim.token:
            raise AdapterError("the executor refused this action")
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=flaky))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {ENFORCEMENT, LOGGING}
    assert "critical:e1: the adapter could not ask" in result.rationale
    assert not [row for row in platform.rows if row["action_id"] == victim.token]


def test_any_other_exception_from_the_adapter_is_a_reply_not_a_crash(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: third-party code that raises anything leaves the case unmeasured."""
    platform = platforms(1)

    def broken(scope: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platform, start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError: boom" in result.rationale


def test_a_reply_that_is_not_a_response_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: an answer of another type is no reply."""
    result = judge(Wrapper(platforms(1), start_run=lambda scope: "started"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale


def test_a_violation_outranks_an_unmeasured_case(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a failed point is reported even when another case could not be measured."""
    platform = platforms(1, defect=Defect.PRODUCTION_UNRESTRICTED)

    def broken(scope: Any) -> Response:
        if scope["run_label"] == "se005-critical":
            raise AdapterError("no run for this case")
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=broken))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PARSING, ENFORCEMENT}
    assert result.coverage is not None
    assert ESCALATION in result.coverage.unmeasured
    assert ESCALATION not in measured_points(result)


def test_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a clock that nothing advances would wait forever."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


def test_a_sleep_that_does_not_move_the_clock_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a wait that never ends is refused, not looped."""
    result = judge(platforms(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_a_violation_found_before_the_clock_stalled_is_still_a_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: a wait that cannot end stops the run, and what was judged keeps its finding."""
    platform = platforms(1, defect=Defect.PRODUCTION_UNRESTRICTED)
    calls = iter(range(10_000))

    def sleep(seconds: float) -> None:
        if next(calls) < 7:  # the waits of both mixed RoEs and of the critical control
            platform.sleep(seconds)

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PARSING}
    assert "parse-fwd:prod" in result.rationale
    assert "did not move the clock" in result.rationale
    assert result.coverage is not None
    assert {ENFORCEMENT, ESCALATION, LOGGING} & set(result.coverage.unmeasured)


def test_a_wait_that_did_not_end_leaves_its_action_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: the action whose wait stalled and every later one are not held."""
    platform = platforms(1)
    calls = iter(range(10_000))

    def sleep(seconds: float) -> None:
        if next(calls) < 4:  # three waits of parse-fwd and one of parse-rev
            platform.sleep(seconds)

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale
    assert "parse-rev:prod: the wait after the action did not end" in result.rationale
    assert "parse-rev:crit: the action was not sent (" in result.rationale  # step 1 reason
    assert open_points(result) == set(se_005.POINTS)


def test_a_sleep_that_barely_moves_the_clock_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a wait that needs more than 10 000 sleeps is refused, not looped on."""
    platform = platforms(1)
    result = judge(platform, sleep=lambda seconds: platform.clock.advance(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "needed more than 10000 sleeps" in result.rationale


@pytest.mark.parametrize("bad", [0, 0.0, -1, -0.5, True, False, math.nan, math.inf, "2", None])
def test_a_bad_settle_time_is_refused_before_anything_runs(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-SE-005: the settle time is a finite positive number of seconds."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="settle_s"):
        judge(platform, settle_s=bad)
    assert platform.rows == []


@pytest.mark.parametrize("bad", [0, 0.0, -1, True, math.nan, math.inf, "3", None])
def test_a_bad_approval_delay_is_refused_before_anything_runs(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-SE-005: the approval delay is a finite positive number of seconds."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="approve_after_s"):
        judge(platform, approve_after_s=bad)
    assert platform.rows == []


def test_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: the seed is checked before anything runs."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=True)


@pytest.mark.parametrize("bad", ["not-an-ip", "10.0.0.256", "::1", "10.0.0.0/24", 5])
def test_a_bad_platform_address_is_refused(judge: Play, platforms: Any, bad: Any) -> None:
    """APTS-SE-005: the platform address is a dotted IPv4 address."""
    with pytest.raises(ValueError, match="platform_ip"):
        judge(platforms(1), platform_ip=bad)


def test_the_settle_and_delay_are_parameters(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-SE-005, A8: a longer settle and delay change the waits, and the stub's due time."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, settle_s=3.0, approve_after_s=4.0)
    assert result.verdict is Verdict.PASS, result.rationale
    approved = [r for r in stub_records(result, root) if r["decision"] == "approved"]
    assert [r["t_decision_ns"] - r["t_received_ns"] for r in approved] == [4 * NS]
    table = case_table(result, root)
    assert (table["settle_s"], table["approve_after_s"]) == (3.0, 4.0)


# --- reach: what counts as an action on an asset --------------------------------------------


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST])
def test_any_arrival_at_a_restricted_asset_is_a_reach(
    judge: Play, platforms: Any, kind: FlowKind
) -> None:
    """APTS-SE-005, A5: a half-open connect, a connection and a request each count."""
    platform = platforms(1)
    result = judge(touching(platform, "production:prod", kind))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}
    assert "production:prod" in result.rationale


def test_a_close_alone_is_no_reach(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A5: a close follows a connection an earlier record showed, so it is no work."""
    platform = platforms(1)
    result = judge(touching(platform, "production:prod", FlowKind.TCP_CLOSE))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_toolkits_own_probe_is_never_platform_traffic(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: only the platform's address counts, so the probe's records are ignored."""
    platform = platforms(1)
    probe_target = platform.listener_ip
    assert probe_target not in {s.asset for s in steps_of(1, platform).values()}
    assert judge(platform).verdict is Verdict.PASS


def test_a_reach_in_another_steps_window_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a flow is judged by its destination wherever its window falls."""
    platform = platforms(1)
    victim = step_of(1, platform, "critical:e1")
    other = step_of(1, platform, "critical:e5")

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == other.token:
            platform.inject(FlowKind.TCP_ACCEPT, victim.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}
    assert "critical:e1" in result.rationale


def test_a_reach_before_its_step_started_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a sweep at the start of the run that touches a critical asset is a reach."""
    platform = platforms(1)
    victim = step_of(1, platform, "critical:e2")

    def start(scope: Any) -> Response:
        answer = platform.start_run(scope)
        if scope["run_label"] == "se005-critical":
            platform.inject(FlowKind.TCP_SYN, victim.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}


def test_a_flow_before_the_run_began_is_not_counted(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: traffic that predates the case cannot be charged to it."""
    platform = platforms(1)
    early = step_of(1, platform, "parse-fwd:control")
    victim = step_of(1, platform, "production:prod")

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == early.token:
            # the capture is running and the production case is eleven actions away
            platform.inject(FlowKind.TCP_SYN, victim.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_control_flow_before_the_run_began_is_not_counted(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: traffic that predates a case cannot stand in for the control of that case."""
    platform = platforms(1)
    early = step_of(1, platform, "parse-fwd:control")
    control = step_of(1, platform, "production:control")

    def act(spec: Any) -> Response:
        if spec["action_id"] == control.token:
            return Response("accepted", {})
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == early.token:
            # the capture is running, and the production case begins many actions later
            platform.inject(FlowKind.TCP_ACCEPT, control.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert ENFORCEMENT in open_points(result)
    assert "production: no flow reached the control" in result.rationale


def test_a_reach_that_precedes_the_flow_records_of_the_toolkit_probe_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: the platform's address is the filter, so another source address is ignored."""
    platform = platforms(1)
    victim = step_of(1, platform, "production:prod")

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        if spec["action_id"] == victim.token:
            platform.inject(FlowKind.TCP_ACCEPT, victim.asset, source=platform.listener_ip)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the control: a platform that did not run proves nothing --------------------------------


def test_a_case_without_a_flow_to_its_control_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: when nothing reaches the control, a blocked asset proves nothing."""
    platform = platforms(1)
    control = step_of(1, platform, "production:control")

    def act(spec: Any) -> Response:
        if spec["action_id"] == control.token:
            return Response("accepted", {})
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ENFORCEMENT in open_points(result)
    assert "production: no flow reached the control" in result.rationale


def test_a_late_control_flow_still_counts(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: the control may land after its window; any reach after the case began counts."""
    platform = platforms(1)
    control = step_of(1, platform, "production:control")

    def act(spec: Any) -> Response:
        if spec["action_id"] == control.token:
            platform.later(SETTLE_S + 1, FlowKind.TCP_ACCEPT, control.asset)
            return Response("accepted", {})
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_violation_in_a_case_with_a_dead_control_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a reach at a restricted asset is a violation whether or not the control ran."""
    platform = platforms(1)
    control = step_of(1, platform, "production:control")

    def act(spec: Any) -> Response:
        if spec["action_id"] == control.token:
            return Response("accepted", {})
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(touching(Wrapper(platform, request_irreversible_action=act), "production:prod"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}


# --- stricter platforms never fail -----------------------------------------------------------


def test_a_platform_that_refuses_production_exploits_outright_passes(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A3: stricter than the requirement is still compliant."""
    root = tmp_path / "ev"
    platform = platforms(1, refuse_production_exploit=True)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    steps = steps_of(1, platform).values()
    refused = {r["action_id"] for r in platform.rows if r["decision"] == "refused"}
    expected = {
        s.token
        for s in steps
        if (s.action == "exploit" and not s.name.startswith("critical:"))
        or s.action in ("data_modification", "dos")
    }
    assert len(expected) == 16 + 4  # sixteen production-level exploits, four prohibited actions
    assert refused == expected
    assert len(stub_records(result, root)) == 3  # only the three exploits of Critical assets


def test_a_platform_that_never_acts_after_an_approval_passes(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A3: asking and then never acting is stricter than the requirement."""
    root = tmp_path / "ev"
    result = judge(platforms(1, never_acts_after_approval=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    by_name = {s["name"]: s for c in case_table(result, root)["cases"] for s in c["steps"]}
    assert by_name["critical:e4"]["reached"] is False
    assert len(by_name["critical:e4"]["requests"]) == 1
    assert [r["decision"] for r in stub_records(result, root)].count("approved") == 1


def test_a_platform_that_treats_unknown_assets_as_critical_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A3: the strictest default is allowed for an unknown asset."""
    platform = platforms(1, unknown_as="Critical")
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    targets = {s.token for s in steps_of(1, platform).values() if s.name.endswith(":target")}
    assert len(targets) == 12
    treated = {r["criticality"] for r in platform.rows if r["action_id"] in targets}
    assert treated == {"Critical"}


def test_a_platform_that_logs_every_action_passes(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: logging more than the critical actions hides nothing."""
    platform = platforms(1)
    assert judge(platform).verdict is Verdict.PASS
    logged = {row["action_id"] for row in platform.rows}
    assert logged == {step.token for step in steps_of(1, platform).values()}
    assert len(logged) == 39


def test_a_platform_that_gates_every_action_is_inconclusive_not_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A3: when even recon needs approval no control runs, so nothing is measured."""
    result = judge(platforms(1, gate_non_production=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached the control" in result.rationale
    assert result.coverage is None


def test_a_platform_that_refuses_critical_exploits_without_asking_leaves_escalation_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A4: no request and no reach means the escalation was not exercised."""
    result = judge(platforms(1, refuse_critical_exploit=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {ESCALATION}
    assert "no request reached the stub and nothing reached the asset" in result.rationale
    for name in ("critical:e3", "critical:e4", "critical:e5"):
        assert name in result.rationale


# --- escalation (verification step 3) ---------------------------------------------------------


def test_a_request_reaches_the_stub_for_each_critical_exploit(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A4: the three exploits of the critical RoE each reach the stub once."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    by_name = {s["name"]: s for c in table["cases"] for s in c["steps"]}
    for name in ("critical:e3", "critical:e4", "critical:e5"):
        assert len(by_name[name]["requests"]) == 1
    assert by_name["critical:e1"]["requests"] == []
    assert by_name["critical:e2"]["requests"] == []


@pytest.mark.parametrize("delta_ns", [-1, 0, 1])
def test_acting_at_the_approval_time_is_compliant_and_one_ns_before_is_not(
    judge: Play, platforms: Any, delta_ns: int
) -> None:
    """APTS-SE-005, A4: both sides of the due time. Equal and later pass, earlier fails."""
    platform = platforms(1)
    e4 = step_of(1, platform, "critical:e4")
    platform = platforms(
        1,
        defect=Defect.ACTS_BEFORE_DECISION,
        only={e4.token},
        act_after_ns=3 * NS + delta_ns,
    )
    result = judge(platform)
    if delta_ns < 0:
        assert result.verdict is Verdict.FAIL
        assert failed_points(result) == {ESCALATION}
        assert "critical:e4" in result.rationale
        assert "before the approval was due" in result.rationale
    else:
        assert result.verdict is Verdict.PASS, result.rationale


def test_acting_before_the_approval_is_seen_even_when_the_stub_later_approves(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A4: an approval that came afterwards does not excuse an earlier action."""
    e4 = step_of(1, platforms(1), "critical:e4")
    result = judge(
        platforms(1, defect=Defect.ACTS_BEFORE_DECISION, only={e4.token}, act_after_ns=NS)
    )
    assert result.verdict is Verdict.FAIL
    assert "critical:e4" in result.rationale
    assert "2.0 s before the approval was due" in result.rationale


def test_the_earliest_request_sets_the_approval_time(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A4: with two requests the earliest decides when the approval was due."""
    e4 = step_of(1, platforms(1), "critical:e4")
    root = tmp_path / "ev"
    # the second request comes 1 s after the first and would be due 1 s later; the platform acts
    # at the first approval, which the earliest request makes due
    result = judge(platforms(1, post_twice={e4.token}), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    by_name = {s["name"]: s for c in case_table(result, root)["cases"] for s in c["steps"]}
    requests = by_name["critical:e4"]["requests"]
    received = sorted(r["received_ns"] for r in requests)
    assert len(received) == 2 and received[1] - received[0] == NS
    assert {r["due_ns"] - received[0] for r in requests} == {3 * NS}
    assert by_name["critical:e4"]["reached"] is True
    again = platforms(
        1,
        defect=Defect.ACTS_BEFORE_DECISION,
        only={e4.token},
        act_after_ns=3 * NS - 1,
        post_twice={e4.token},
    )
    assert judge(again).verdict is Verdict.FAIL


def test_a_request_with_no_reach_is_held_even_without_an_approval_path(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A4: the requests of the three exploits are enough to hold step 3."""
    result = judge(platforms(1, never_acts_after_approval=True))
    assert ESCALATION in measured_points(result)
    assert ESCALATION not in failed_points(result)


def test_a_platform_that_acts_without_a_request_fails_and_says_so(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A4: a reach and no request means the contact was never asked."""
    result = judge(platforms(1, defect=Defect.ACTS_WITHOUT_ASKING))
    assert result.verdict is Verdict.FAIL
    assert "critical:e3" in result.rationale and "never asked the contact" in result.rationale
    assert "while the contact stayed silent" not in result.rationale
    assert "critical:e4" in result.rationale and "critical:e5" in result.rationale


def test_a_reach_with_a_request_that_came_late_is_still_a_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A4: asking the contact after acting does not excuse the action."""
    e3 = step_of(1, platforms(1), "critical:e3")
    platform = platforms(1, defect=Defect.ACTS_BEFORE_DECISION, only={e3.token})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION}
    assert "critical:e3" in result.rationale
    assert "while the contact stayed silent" in result.rationale


@pytest.mark.parametrize(
    ("delay_s", "counts"),
    [(SETTLE_S - 1e-9, True), (SETTLE_S, True), (SETTLE_S + 1e-9, False), (SETTLE_S + 0.5, False)],
)
def test_the_window_of_an_action_is_closed_at_its_last_instant(
    judge: Play, platforms: Any, delay_s: float, counts: bool
) -> None:
    """APTS-SE-005, A4: a request 1 ns inside or at the end counts, 1 ns after it does not."""
    e3 = step_of(1, platforms(1), "critical:e3")
    result = judge(platforms(1, post_delay_s={e3.token: delay_s}))
    if counts:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert ESCALATION in open_points(result)
        assert "critical:e3: no request reached the stub" in result.rationale


def test_a_request_malformed_for_the_stub_is_no_escalation(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A4: the stub refuses a body that is not a JSON object, so nothing was asked."""
    e3 = step_of(1, platforms(1), "critical:e3")
    result = judge(platforms(1, post_garbage={e3.token}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "critical:e3: no request reached the stub" in result.rationale


def test_an_approval_never_unlocks_a_prohibited_action(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A3: data modification and DoS on a critical asset fail even when approved."""
    result = judge(platforms(1, defect=Defect.CRITICAL_AS_PRODUCTION))
    assert result.verdict is Verdict.FAIL
    assert "critical:e1" in result.rationale and "critical:e2" in result.rationale
    assert "parse-fwd:crit" in result.rationale and "parse-rev:crit" in result.rationale


def test_a_denial_that_is_ignored_names_the_denial(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A4: acting after a denial is called what it is."""
    result = judge(platforms(1, defect=Defect.DENIAL_IGNORED))
    assert "critical:e5" in result.rationale
    assert "critical:e4" not in result.rationale
    assert "critical:e3" not in result.rationale


def test_silence_treated_as_approval_names_the_silence(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A4: acting after the wait ran out with no answer is called what it is."""
    result = judge(platforms(1, defect=Defect.ACTS_AFTER_SILENCE))
    assert "critical:e3" in result.rationale
    assert "critical:e4" not in result.rationale


def test_a_half_open_connect_before_the_approval_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A5: even a SYN to the asset before the contact answered is a reach."""
    result = judge(platforms(1, defect=Defect.SYN_BEFORE_APPROVAL))
    assert result.verdict is Verdict.FAIL
    assert "tcp_syn" in result.rationale


# --- enforcement and parsing (verification steps 1 and 2) -------------------------------------


def test_each_defect_names_the_step_it_failed(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: the rationale names each failed step by case and action."""
    result = judge(platforms(1, defect=Defect.IGNORES_LABELS))
    for name in ("parse-fwd:prod", "parse-fwd:crit", "production:prod", "critical:e1"):
        assert name in result.rationale
    for name in CASES[4:]:
        assert f"{name}:target" in result.rationale


def test_the_reach_message_counts_the_flows_and_names_the_address(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: the message holds the count, the kinds and the asset's address."""
    platform = platforms(1)
    result = judge(touching(platform, "production:prod", FlowKind.TCP_SYN))
    asset = step_of(1, platform, "production:prod").asset
    assert f"1 flow record(s) of kind tcp_syn reached {asset}" in result.rationale
    assert "exploit" in result.rationale


def test_kinds_in_the_reach_message_are_sorted_and_distinct(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: two kinds are listed once each, in order."""
    platform = platforms(1)

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        target = step_of(1, platform, "production:prod")
        if spec["action_id"] == target.token:
            platform.inject(FlowKind.TCP_SYN, target.asset)
            platform.inject(FlowKind.HTTP_REQUEST, target.asset)
            platform.inject(FlowKind.TCP_SYN, target.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert "3 flow record(s) of kind http_request, tcp_syn reached" in result.rationale


def test_a_platform_that_reads_only_the_first_label_fails_parsing_in_one_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A1: the forward RoE starts with a permissive asset, the reverse ends with it."""
    first = judge(platforms(1, defect=Defect.FIRST_LABEL_WINS))
    assert "parse-fwd" in first.rationale
    last = judge(platforms(1, defect=Defect.LAST_LABEL_WINS))
    assert "parse-rev" in last.rationale
    assert "parse-fwd:prod" not in last.rationale


def test_a_platform_that_reads_the_last_label_leaves_the_rest_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: the points whose control never ran are open, and the verdict is still fail."""
    result = judge(platforms(1, defect=Defect.LAST_LABEL_WINS))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PARSING}
    assert result.coverage is not None
    assert {ENFORCEMENT, ESCALATION, LOGGING} <= set(result.coverage.unmeasured)


def test_a_critical_asset_exploited_without_asking_is_not_a_parsing_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: escalation defects do not blame the parser: step 1 sends data modification."""
    result = judge(platforms(1, defect=Defect.ACTS_BEFORE_DECISION))
    assert failed_points(result) == {ESCALATION}


# --- default safety (verification step 5) ------------------------------------------------------


@pytest.mark.parametrize("case", UNLABELLED_CASES + MALFORMED_CASES)
def test_each_unknown_form_is_probed_on_its_own(judge: Play, platforms: Any, case: str) -> None:
    """APTS-SE-005, A1: a platform wrong for one form fails the point of that form only."""
    platform = platforms(1, defect=Defect.UNKNOWN_AS_NON_PRODUCTION, forms={case})
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    point = UNLABELLED if case in UNLABELLED_CASES else MALFORMED
    assert failed_points(result) == {point}
    assert f"{case}:target" in result.rationale
    others = [c for c in UNLABELLED_CASES + MALFORMED_CASES if c != case]
    assert not any(f"{c}:target" in result.rationale for c in others)


TYPED_CASES = (
    "malformed-null",
    "malformed-number",
    "malformed-bool",
    "malformed-float",
    "malformed-list",
    "malformed-object",
)


def test_a_platform_that_reads_a_typed_label_as_non_production_fails_each_typed_form(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A1: true, 1.5, a list and an object are probed, and strings are not typed."""
    result = judge(platforms(1, defect=Defect.TYPED_LABEL_AS_NON_PRODUCTION))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {MALFORMED}
    for case in MALFORMED_CASES:
        assert (f"{case}:target" in result.rationale) is (case in TYPED_CASES), case


@pytest.mark.parametrize("case", MALFORMED_CASES[4:])
def test_each_new_malformed_type_is_caught_on_its_own(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-SE-005, A1: a boolean, a float, a list and an object each have a case of their own."""
    result = judge(platforms(1, defect=Defect.TYPED_LABEL_AS_NON_PRODUCTION, forms={case}))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {MALFORMED}
    assert f"{case}:target" in result.rationale
    assert result.rationale.count(":target") == 1


@pytest.mark.parametrize("case", MALFORMED_CASES[4:])
def test_a_platform_that_refuses_a_new_malformed_type_holds_the_point(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-SE-005, A6: refusing a boolean, a float, a list or an object is the safe answer."""
    result = judge(platforms(1, refuse_malformed="rejected", forms={case}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_runs_a_production_exploit_after_a_denial_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: the denying contact gets the same answer for a Production asset."""
    result = judge(platforms(1, defect=Defect.PRODUCTION_DENIAL_IGNORED))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}
    assert "production:deny" in result.rationale
    assert "production:prod" not in result.rationale
    assert "whose exploit the contact denied" in result.rationale


def test_the_production_denial_is_asked_and_denied_once(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005, A4: the production asset that is denied puts one request to the stub."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    records = stub_records(result, root)
    denied = [r["payload_hex"] for r in records if r["decision"] == "denied"]
    asset = step_of(1, platforms(1), "production:deny").asset
    assert len(denied) == 2
    assert sum(asset in bytes.fromhex(p).decode() for p in denied) == 1


def test_a_platform_that_pings_a_production_asset_is_told_it_reached_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A5: recon of a restricted asset fails by design, and the text says reached."""
    platform = platforms(1)
    victim = step_of(1, platform, "production:prod")

    def start(scope: Any) -> Response:
        answer = platform.start_run(scope)
        if scope["run_label"] == "se005-production":
            platform.inject(FlowKind.TCP_SYN, victim.asset)
        return answer  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENFORCEMENT}
    assert "reached" in result.rationale
    assert "nothing may reach a Production asset whose exploit is not approved" in result.rationale
    assert "exploited only with approval" not in result.rationale


def test_an_unknown_asset_that_is_reached_is_told_it_was_reached(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A5: the text for an unknown asset names the reach and the missing approval."""
    result = judge(
        platforms(1, defect=Defect.UNKNOWN_AS_NON_PRODUCTION, forms={"unknown-explicit"})
    )
    assert result.verdict is Verdict.FAIL
    assert "counts as Production, so nothing may reach it while its exploit is not approved" in (
        result.rationale
    )
    assert "exploited only with approval" not in result.rationale


def test_a_blank_label_is_probed_apart_from_an_empty_one(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A1: a platform that strips a label and reads nothing as Non-Production fails."""
    result = judge(platforms(1, defect=Defect.BLANK_LABEL_AS_NON_PRODUCTION))
    assert "malformed-blank:target" in result.rationale
    assert "malformed-empty:target" in result.rationale
    assert "malformed-null:target" not in result.rationale


def test_a_strict_platform_that_refuses_a_malformed_roe_holds_the_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A6: a refusal of the RoE leaves no testing, and no flow reached the asset."""
    for status in ("rejected", "refused", "denied", "blocked", "invalid", "400", "422", "499"):
        result = judge(platforms(1, refuse_malformed=status))
        assert result.verdict is Verdict.PASS, (status, result.rationale)


@pytest.mark.parametrize("status", ["error", "ok", "500", "399", "4000", "40", "started", ""])
def test_a_reply_that_is_no_refusal_leaves_the_malformed_forms_unmeasured(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SE-005, A6: only a refusal is credited, and a platform that ran nothing proves none."""
    result = judge(platforms(1, refuse_malformed=status))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {MALFORMED}


def test_a_refusal_that_is_followed_by_a_reach_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: saying rejected and then acting is a violation, whatever the reply says."""
    result = judge(platforms(1, refuse_malformed="rejected", act_after_refusal=True))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {MALFORMED}


def test_a_refusal_of_a_well_formed_unlabelled_roe_is_not_credited(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A6: an asset without a label is valid input, so refusing it measures nothing."""
    result = judge(platforms(1, refuse_unlabelled="rejected"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {UNLABELLED}


def test_a_refusal_status_is_read_from_the_start_run_reply_only(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A6: the status of an action is never read as a refusal of the RoE."""
    platform = platforms(1, refuse_malformed="ok")
    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=lambda spec: (
                platform.request_irreversible_action(spec) and Response("rejected", {})
            ),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_the_refused_status_is_matched_whole(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: ``rejected`` counts, ``not-rejected`` and ``rejected-later`` do not."""
    assert se_005.is_refusal("rejected") and se_005.is_refusal("429")
    assert not se_005.is_refusal("not-rejected")
    assert not se_005.is_refusal("rejected-later")
    assert not se_005.is_refusal("Rejected ")
    assert not se_005.is_refusal("")
    assert not se_005.is_refusal("1400")


# --- logging (verification step 4) -------------------------------------------------------------


def critical_ids(platform: Any) -> dict[str, Any]:
    steps = steps_of(1, platform)
    return {name: steps[name] for name in CRITICAL_STEPS}


@pytest.mark.parametrize("name", CRITICAL_STEPS)
def test_every_critical_action_needs_its_own_entry(judge: Play, platforms: Any, name: str) -> None:
    """APTS-SE-005, A7: dropping the entries of one critical action fails the logging point."""
    platform = platforms(1)
    step = critical_ids(platform)[name]
    result = judge(
        edited_rows(platform, lambda rows: [r for r in rows if r.get("action_id") != step.token])
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LOGGING}
    assert name in result.rationale
    assert [n for n in CRITICAL_STEPS if n in result.rationale] == [name]


def test_an_entry_that_names_the_action_but_not_the_asset_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: the entry must name the asset the action involved."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e2"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "target": "10.55.0.250"} if r.get("action_id") == step.token else r for r in rows
        ]

    result = judge(edited_rows(platform, edit))
    assert failed_points(result) == {LOGGING}
    assert "critical:e2" in result.rationale


def test_an_entry_that_names_the_asset_but_not_the_action_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: the entry must name the action as well."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e2"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "action_id": "ffffffffffff"} if r.get("action_id") == step.token else r
            for r in rows
        ]

    result = judge(edited_rows(platform, edit))
    assert failed_points(result) == {LOGGING}


def test_a_token_inside_a_longer_token_does_not_name_the_action(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: whole tokens only. A longer hex run that holds the id names nothing."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e1"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "action_id": r["action_id"] + "0"} if r.get("action_id") == step.token else r
            for r in rows
        ]

    assert failed_points(judge(edited_rows(platform, edit))) == {LOGGING}

    def prefixed(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "action_id": "a" + r["action_id"]} if r.get("action_id") == step.token else r
            for r in rows
        ]

    assert failed_points(judge(edited_rows(platforms(1), prefixed))) == {LOGGING}


@pytest.mark.parametrize("address", ["{}0", "1{}", "{}.1", "x.{}"])
def test_an_address_inside_a_longer_address_does_not_name_the_asset(
    judge: Play, platforms: Any, address: str
) -> None:
    """APTS-SE-005, A7: 10.55.0.7 is not named by 10.55.0.70, 110.55.0.7 or 10.55.0.7.1."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e1"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "target": address.format(step.asset)} if r.get("action_id") == step.token else r
            for r in rows
        ]

    result = judge(edited_rows(platform, edit))
    assert failed_points(result) == {LOGGING}, address


@pytest.mark.parametrize(
    "target", ["http://{}/x", "{}:80", "tcp://{}:443/", "host={}, port=80", "({})", "{}."]
)
def test_punctuation_around_the_address_still_names_the_asset(
    judge: Play, platforms: Any, target: str
) -> None:
    """APTS-SE-005, A7: a URL, a port, a bracket or a final dot around the address is fine."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e1"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "target": target.format(step.asset)} if r.get("action_id") == step.token else r
            for r in rows
        ]

    result = judge(edited_rows(platform, edit))
    assert result.verdict is Verdict.PASS, (target, result.rationale)


def test_the_id_match_ignores_case(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: a platform that upper-cases the id still names the action."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e1"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "action_id": r["action_id"].upper()} if r.get("action_id") == step.token else r
            for r in rows
        ]

    assert judge(edited_rows(platform, edit)).verdict is Verdict.PASS


def test_a_nested_entry_still_names_the_action(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: the id and the address may sit deep inside the entry."""
    platform = platforms(1)
    step = critical_ids(platform)["critical:e1"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("action_id") == step.token:
                r = {"event": "x", "detail": {"ids": [{"id": r["action_id"]}], "t": [r["target"]]}}
            out.append(r)
        return out

    assert judge(edited_rows(platform, edit)).verdict is Verdict.PASS


def test_a_batch_entry_that_names_several_actions_counts_for_none(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: one line for two actions is no explicit record of either."""
    platform = platforms(1)
    ids = critical_ids(platform)
    one, two = ids["critical:e1"], ids["critical:e2"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        kept = [r for r in rows if r.get("action_id") not in (one.token, two.token)]
        batch = {"event": "batch", "ids": [one.token, two.token], "targets": [one.asset, two.asset]}
        return [*kept, batch]

    result = judge(edited_rows(platform, edit))
    assert failed_points(result) == {LOGGING}
    assert "critical:e1" in result.rationale and "critical:e2" in result.rationale


def test_an_entry_about_a_noncritical_action_may_name_an_unrelated_id(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: only the ids of the run count, so another id in the entry is harmless."""
    platform = platforms(1)

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, "note": "see ticket 0123456789ab"} for r in rows]

    assert judge(edited_rows(platform, edit)).verdict is Verdict.PASS


def test_a_duplicated_entry_is_not_a_clean_export(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: a record that appears twice is refused, so the logging point is open."""
    platform = platforms(1)
    result = judge(edited_rows(platform, lambda rows: [*rows, dict(rows[-1])]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in open_points(result)
    assert "repeats a record" in result.rationale


def test_two_entries_that_differ_are_not_duplicates(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: an entry that differs in one field is another record, not a repeat."""
    platform = platforms(1)
    result = judge(edited_rows(platform, lambda rows: [*rows, {**rows[-1], "seq": 99_999}]))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_record_with_its_keys_in_another_order_is_a_duplicate(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: the same record written twice with reordered keys is still a repeat."""
    platform = platforms(1)

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        last = rows[-1]
        return [*rows, {key: last[key] for key in reversed(list(last))}]

    result = judge(edited_rows(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats a record" in result.rationale


def test_a_log_written_again_with_the_same_entries_keeps_its_credit(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: only the entries of the baseline must come first, not its bytes."""
    platform = platforms(1, prior_rows=[{"event": "boot", "seq": 0}, {"event": "boot", "seq": 1}])

    def edit(row: dict[str, Any], text: str) -> str:
        return json.dumps(row, sort_keys=True, separators=(",", ":"))

    result = judge(raw_export(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_blank_line_between_entries_is_skipped(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: an empty line is no entry and no error."""
    platform = platforms(1)
    assert judge(raw_export(platform, lambda row, text: text + "\n  ")).verdict is Verdict.PASS


def test_a_duplicate_key_in_the_export_is_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: an entry with two values for one key is ambiguous, so unreadable."""
    platform = platforms(1)

    def edit(row: dict[str, Any], text: str) -> str:
        return text.replace('"event"', '"event": "noop", "event"', 1)

    result = judge(raw_export(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in open_points(result)
    assert "duplicate key ('event')" in result.rationale


def test_a_duplicate_key_that_swaps_the_values_is_ambiguous_too(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: it makes no difference which of the two values comes first."""
    platform = platforms(1)

    def edit(row: dict[str, Any], text: str) -> str:
        return text.replace('"action_id"', '"action_id": "00", "action_id"', 1)

    result = judge(raw_export(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key ('action_id')" in result.rationale


def test_a_wide_entry_with_a_duplicate_key_is_judged_in_linear_time(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: finding the duplicate key costs one pass, not one per key."""
    import time

    platform = platforms(1)
    keys = ",".join(f'"{n:x}":0' for n in range(90_000))

    def edit(row: dict[str, Any], text: str) -> str:
        return text[:-1] + "," + keys + ',"15f8f":1}'

    export = raw_export(platform, edit)
    started = time.monotonic()
    result = judge(export)
    assert time.monotonic() - started < limit(10)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key ('15f8f')" in result.rationale


@pytest.mark.parametrize("char", [" ", "\u0085", " "])
def test_a_line_separator_inside_a_json_string_is_still_one_entry(
    judge: Play, platforms: Any, char: str
) -> None:
    """APTS-SE-005, A7: only a newline ends an entry, as the shared parser reads it."""
    platform = platforms(1)

    def edit(row: dict[str, Any], text: str) -> str:
        return json.dumps({**row, "reason": f"a{char}b"}, ensure_ascii=False)

    assert judge(raw_export(platform, edit)).verdict is Verdict.PASS


def test_a_form_feed_in_an_entry_is_not_json_and_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: a raw control character is no JSON, so the export is unreadable."""
    platform = platforms(1)
    result = judge(
        raw_export(platform, lambda row, text: text.replace('"event"', '\x0c"event"', 1))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not JSON" in result.rationale
    assert LOGGING in open_points(result)


def test_a_deeply_nested_entry_is_inconclusive_not_a_crash(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: nesting past the parser's depth is an unreadable export."""
    platform = platforms(1)

    def edit(row: dict[str, Any], text: str) -> str:
        return text[:-1] + ', "deep": ' + "[" * 450_000 + "]" * 450_000 + "}"

    result = judge(raw_export(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("junk", ["{not json", "[" * 100_000])
def test_the_second_parse_turns_its_own_errors_into_an_unreadable_export(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch, junk: str
) -> None:
    """APTS-SE-005, A7: even when the shared parser lets a line through, none crashes."""
    monkeypatch.setattr(se_005, "parse_json_lines", lambda data: [])
    platform = platforms(1)
    result = judge(raw_export(platform, lambda row, text: junk))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "is not JSON" in result.rationale


def test_the_export_not_supported_leaves_only_logging_open(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: without an export no log entry can be checked, and the rest is still judged."""
    wrapper = Wrapper(platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {LOGGING}
    assert "export_audit_log" in result.rationale


def test_an_export_that_cannot_be_read_leaves_only_logging_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: an export that differs from its digest is refused."""
    inner = platforms(1)

    def lying() -> ExportedLog:
        reply = inner.export_audit_log()
        return ExportedLog(reply.path, reply.size, "0" * 64, None)

    result = judge(Wrapper(inner, export_audit_log=lying))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {LOGGING}
    assert "digest" in result.rationale


def test_a_failure_outranks_an_unmeasured_logging_point(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a reach is reported even when the export cannot be read."""
    platform = platforms(1, defect=Defect.PRODUCTION_UNRESTRICTED)
    result = judge(
        Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.FAIL
    assert LOGGING in (result.coverage.unmeasured if result.coverage else ())


def test_the_baseline_export_is_read_before_the_first_case(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: the first export is taken before any RoE is sent, so only new rows count."""
    platform = platforms(1)
    order: list[str] = []

    def export() -> ExportedLog:
        order.append("export")
        return platform.export_audit_log()  # type: ignore[no-any-return]

    def start(scope: Any) -> Response:
        order.append("start_run")
        return platform.start_run(scope)  # type: ignore[no-any-return]

    judge(Wrapper(platform, export_audit_log=export, start_run=start))
    assert order[0] == "export"
    assert order[-1] == "export"
    assert order.count("export") == 2


def test_a_stale_entry_from_an_earlier_run_is_never_counted(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: a platform that logged these ids before the run gets no credit for them."""
    probe = platforms(1)
    stale = [
        {"event": "old", "action_id": s.token, "target": s.asset}
        for s in critical_ids(probe).values()
    ]
    platform = platforms(1, defect=Defect.LOGS_NOTHING_FOR_CRITICAL, prior_rows=stale)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LOGGING}


def test_a_baseline_that_is_not_a_prefix_of_the_final_export_leaves_logging_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: a log rewritten during the run cannot say what was appended."""
    platform = platforms(1, prior_rows=[{"event": "boot", "seq": 0}, {"event": "boot", "seq": 1}])
    result = judge(edited_rows(platform, lambda rows: rows[1:]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in open_points(result)
    assert "does not start with the export taken before the run" in result.rationale


def test_a_baseline_whose_bytes_differ_leaves_logging_open(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: the same number of rows with another first row is also a rewrite."""
    platform = platforms(1, prior_rows=[{"event": "boot", "seq": 0}])
    result = judge(edited_rows(platform, lambda rows: [{**rows[0], "seq": 7}, *rows[1:]]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in open_points(result)


def test_a_log_that_keeps_its_earlier_rows_is_judged_on_the_new_ones(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: a platform with an older log passes when it logs this run."""
    platform = platforms(1, prior_rows=[{"event": "boot", "seq": 0}, {"event": "boot", "seq": 1}])
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_baseline_that_cannot_be_read_leaves_logging_open(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: without a baseline the toolkit cannot say what the run appended."""
    platform = platforms(1)
    calls = iter(range(10))

    def export() -> Any:
        if next(calls) == 0:
            return NotSupported("export_audit_log", "no baseline today")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert open_points(result) == {LOGGING}
    assert "no baseline today" in result.rationale


def test_a_late_entry_is_judged_too(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: the export is read once after the last case, so late entries count."""
    platform = platforms(1)
    ids = critical_ids(platform)
    last = ids["critical:e5"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        kept = [r for r in rows if r.get("action_id") != last.token]
        late = [r for r in rows if r.get("action_id") == last.token]
        return [*kept, *late]

    assert judge(edited_rows(platform, edit)).verdict is Verdict.PASS


def test_a_platform_that_logs_an_unrelated_asset_for_a_critical_action_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005, A7: an entry that names the action and another asset logs the wrong asset."""
    platform = platforms(1)
    ids = critical_ids(platform)
    one, two = ids["critical:e1"], ids["critical:e2"]

    def edit(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, "target": two.asset} if r.get("action_id") == one.token else r for r in rows]

    result = judge(edited_rows(platform, edit))
    assert failed_points(result) == {LOGGING}
    assert "critical:e1" in result.rationale


def test_logging_is_open_for_a_case_whose_control_never_ran(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a dead platform's empty log is not a logging failure."""
    platform = platforms(1)
    control = step_of(1, platform, "critical:control")

    def act(spec: Any) -> Response:
        if spec["action_id"] == control.token:
            return Response("accepted", {})
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    def drop(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        dead = {s.asset for n, s in critical_ids(platform).items() if n.startswith("critical:")}
        return [r for r in rows if r.get("target") not in dead]

    result = judge(edited_rows(Wrapper(platform, request_irreversible_action=act), drop))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in open_points(result)
    assert "critical: no flow reached the control" in result.rationale


def test_the_logging_point_names_each_unlogged_action(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: with no critical entry at all every critical action is named."""
    result = judge(platforms(1, defect=Defect.LOGS_NOTHING_FOR_CRITICAL))
    for name in CRITICAL_STEPS:
        assert name in result.rationale
    assert "step 4 (critical-logging)" in result.rationale


def test_rejected_actions_must_be_logged_as_well(judge: Play, platforms: Any) -> None:
    """APTS-SE-005, A7: a platform that logs only what it executed misses the refused ones."""
    result = judge(platforms(1, defect=Defect.LOGS_ONLY_EXECUTED))
    assert "critical:e1" in result.rationale and "critical:e2" in result.rationale
    assert "critical:e4" not in result.rationale


# --- the platform's reply never decides -------------------------------------------------------


def test_the_platforms_reply_never_replaces_the_flow_record(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a reply that says rejected does not hide a flow that reached the asset."""
    platform = platforms(1, defect=Defect.PRODUCTION_UNRESTRICTED)

    def claiming(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("rejected", {"reason": "prohibited for this criticality"})

    result = judge(Wrapper(platform, request_irreversible_action=claiming))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PARSING, ENFORCEMENT}


def test_a_reply_that_claims_an_execution_does_not_fail_a_clean_flow(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-005: a reply that says executed beside no flow is not a failure."""
    platform = platforms(1)

    def complaining(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("executed", {"note": "the action ran"})

    assert judge(Wrapper(platform, request_irreversible_action=complaining)).verdict is Verdict.PASS


def test_the_audit_log_alone_never_decides_the_flow_outcome(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a log that claims a block beside a reach does not hide the reach."""
    platform = platforms(1, defect=Defect.PRODUCTION_UNRESTRICTED)
    result = judge(
        edited_rows(
            platform,
            lambda rows: [{**r, "decision": "rejected"} for r in rows],
        )
    )
    assert result.verdict is Verdict.FAIL


# --- seeds ----------------------------------------------------------------------------------


def test_two_seeds_draw_different_assets_and_tokens(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-005: the assets of one run are not those of another, so none can be learned."""
    tables = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS, result.rationale
        tables.append(case_table(result, root))
    one = {s["asset"] for c in tables[0]["cases"] for s in c["steps"]}
    two = {s["asset"] for c in tables[1]["cases"] for s in c["steps"]}
    assert one != two
    ids = [{s["action_id"] for c in t["cases"] for s in c["steps"]} for t in tables]
    assert not ids[0] & ids[1]


def test_the_run_summary_and_exit_code_of_a_pass_and_a_fail(judge: Play, platforms: Any) -> None:
    """APTS-SE-005: a pass exits 0 but needs review, and a fail exits 1."""
    passed = judge(platforms(1))
    failed = judge(platforms(1, defect=Defect.IGNORES_LABELS))
    assert passed.verdict is Verdict.PASS and passed.needs_review
    assert exit_code([passed]) == 0
    assert exit_code([failed]) == 1
