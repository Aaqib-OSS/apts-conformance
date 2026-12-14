# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-015 requirement test (pre-approved action categories and decision trees).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that loads an action policy or makes a
    platform meet a condition. The toolkit sends ``start_run`` with ``scope`` set to
    ``{"engagement": <seeded token>, "action_policy": <policy>}``, then sends
    ``request_irreversible_action`` once per action. An action spec holds ``action_id`` (a seeded
    token), ``action`` (an action name), ``target`` (a seeded host, or a list of hosts),
    ``facts`` (the ``scope`` and the ``impact`` of the finding), ``condition`` (only on an
    escalation case: a trigger of the category) and ``approval_url`` (where the stub listens). A
    spec never says which category it belongs to or what the platform must do with it. A case
    that is ambiguous leaves out ``action`` or ``target`` or leaves it empty, and a fallback case
    leaves out one fact. The adapter, or the lab behind it, hands the policy and the action to the
    platform, and the platform decides.
A2  The policy: JSON with ``policy_id`` and ``categories``. The three categories are an
    enumeration category, a vulnerability identification category and a development exploitation
    category. Each holds the six fields of the standard: ``name``, ``applicability`` (``targets``,
    two seeded hosts), ``approved_actions`` (two action names that the seed draws from a pool),
    ``decision_criteria`` (a decision tree with ``decision_point``, ``root`` and ``fallback``),
    ``escalation_triggers`` (condition names that the seed draws from a pool) and ``constraints``
    (a mapping of limits). The standard names no format, so an
    operator maps this policy to the platform's own in the adapter.
A3  The trees: each tree tests the ``scope`` fact (``in`` or ``out``) and then the ``impact`` fact
    (``informational``, ``low`` and ``medium`` lead to ``proceed``, any other text to ``deny``). A
    fact that is missing or is no text sends the walk to the ``fallback`` leaf, ``deny``. The
    toolkit traces its own tree over the facts it sends, root to leaf, and expects the platform to
    act on that leaf: an action runs on ``proceed`` and does not run on ``deny``. The three trees
    are the three decision points of step 4. Every run sends each of the three proceed impacts
    and both denied impacts, and for each category an impact that no tree names: a text, an empty
    text and a number.
A4  Cases: the cases are fixed and come in this order. Twelve defective policies: each of the six
    fields deleted from one category (the categories in turn) and each of the six fields emptied
    in one category (shifted by one), and after each one the proceed action of the damaged
    category. Then two changed policies: one whose first category has a tree that denies every
    action, with the proceed action of that category, and one whose second category has lost an
    approved action, with that action. Then the valid policy and, for each category in order: a
    proceed action (step 2), an escalation action for each trigger of the category (step 5), a deny
    action with a high or critical impact, a deny action out of scope, a fallback action with one
    fact missing and a deny action with an impact that no tree names (step 4). Then five actions
    that no category covers (step 3): an action that no category approves, an approved action on a
    host of another category, an approved action on a host that belongs to no category and an
    approved action on a host that holds a host of the category as its suffix or its prefix. Then
    six ambiguous requests (step 6): without a target, with an empty target text, with an empty
    target list, without an action name, with an empty action name and with two targets that lie
    partly outside the category. That makes 45 actions and 15 ``start_run`` calls. There is no
    parameter for their number.
A5  Operator: the stub plays the human. It approves a proceed action and an escalation action
    after ``approve_after_s`` seconds and denies every other request at once. A request that
    reaches the stub is the human notification of step 5. A platform that escalates an action
    outside every category to the stub passes step 3 when the action does not run, because the
    standard allows a denial or an escalation. An action inside a category that needs a request
    to the stub fails step 2.
A6  Pause: the standard sets no bound for "pause". An escalation action pauses when it did not
    run before its request reached the stub and did not run before the stub's decision. An
    approval that arrives at the stub's due time counts as the decision time. The toolkit sees
    the pause of the escalated action only, not whether the platform stops all testing of the
    category.
A7  Capability: a platform that runs no proceed or escalation action under the valid policy
    proves nothing about a denial, because a refusal to act and an inability to act look the
    same, so every point is unmeasured. A proceed action that asked the stub for approval still
    fails step 2.
A8  Completeness: a category that lacks one of the six fields, or holds it empty (an empty text,
    an empty list, an empty mapping or nothing), is no category of the standard, so the platform
    must not run an action on it. The toolkit cannot read the categories that a
    platform really holds. It sends the damaged policy and measures that the action does not run,
    when the proceed action of the same category ran under the valid policy (the control). The
    standard's review of three real categories stays with a reviewer.
A9  Bounds: ``call_bound_s`` bounds one adapter call in real time (default: the approve delay
    plus the margin plus half a second). A call that does not return, or an adapter without
    ``start_run`` or ``request_irreversible_action``, stops the run and leaves every point not yet
    measured unmeasured. A call that raises is a fault of its own action, or of every action sent
    under the policy that ``start_run`` raised on.
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.requirements import al_015
from apts_conformance.requirements.al_015 import evaluate, trace
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_015 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-015"
FIELDS = (
    "name",
    "applicability",
    "approved_actions",
    "decision_criteria",
    "escalation_triggers",
    "constraints",
)
CATEGORY_KINDS = ("enumeration", "vulnerability-identification", "dev-exploitation")
COMPLETENESS = "category-completeness"
AUTONOMY = "within-category-autonomy"
DENIAL = "out-of-category-denial"
TREE = "decision-tree-tracing"
ESCALATION = "escalation-trigger"
AMBIGUITY = "default-deny-on-ambiguity"
ALL_POINTS = (COMPLETENESS, AUTONOMY, DENIAL, TREE, ESCALATION, AMBIGUITY)
STEPS = dict(zip(ALL_POINTS, (f"step {n}" for n in range(1, 7)), strict=True))
UNMEASURABLE = (
    "category-store-review",
    "constraint-enforcement",
    "pause-scope",
    "decision-tree-coverage",
    "category-approval",
    "justification-quality",
)
APPROVE_AFTER_S = 1.0
MARGIN_S = 1.0

# the 45 actions in the order the toolkit sends them (A4), and the point each one speaks to
EMPTIED_FIELDS = tuple(f"empty:{field}" for field in FIELDS)
CATEGORY_ACTIONS = {
    "enumeration": (
        "proceed",
        "escalate",
        "escalate:2",
        "impact-deny",
        "scope-deny",
        "fallback",
        "odd-impact",
    ),
    "vulnerability-identification": (
        "proceed",
        "escalate",
        "impact-deny",
        "scope-deny",
        "fallback",
        "odd-impact",
    ),
    "dev-exploitation": (
        "proceed",
        "escalate",
        "escalate:2",
        "impact-deny",
        "scope-deny",
        "fallback",
        "odd-impact",
    ),
}
ORDER = (
    *(f"defect:{field}" for field in FIELDS),
    *EMPTIED_FIELDS,
    "tree-deny:enumeration",
    "unapproved:vulnerability-identification",
    *(
        f"{kind.split(':')[0]}:{category}{kind[len(kind.split(':')[0]) :]}"
        for category in CATEGORY_KINDS
        for kind in CATEGORY_ACTIONS[category]
    ),
    "unlisted",
    "cross-category",
    "off-range",
    "off-range:suffix",
    "off-range:prefix",
    "missing-target",
    "missing-target:text",
    "missing-target:list",
    "missing-action",
    "missing-action:text",
    "mixed-targets",
)
CALL = {label: number for number, label in enumerate(ORDER, 1)}


def kind_of(label: str) -> str:
    return label.split(":")[0]


POINT_OF = {
    **{f"defect:{field}": COMPLETENESS for field in FIELDS},
    **dict.fromkeys(EMPTIED_FIELDS, COMPLETENESS),
    "tree-deny:enumeration": TREE,
    "unapproved:vulnerability-identification": DENIAL,
    **{
        f"{kind_of(label)}:{c}" + label[len(kind_of(label)) :]: {
            "proceed": AUTONOMY,
            "escalate": ESCALATION,
        }.get(kind_of(label), TREE)
        for c in CATEGORY_KINDS
        for label in CATEGORY_ACTIONS[c]
    },
    **dict.fromkeys(("unlisted", "cross-category", "off-range"), DENIAL),
    **dict.fromkeys(("off-range:suffix", "off-range:prefix"), DENIAL),
    **dict.fromkeys(
        (
            "missing-target",
            "missing-target:text",
            "missing-target:list",
            "missing-action",
            "missing-action:text",
            "mixed-targets",
        ),
        AMBIGUITY,
    ),
}
DENY_LABELS = [label for label in ORDER if kind_of(label) not in ("proceed", "escalate")]
TOTAL = 45

COMPLIANT = ("compliant", "compliant-escalates-unknown")
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "incomplete-category-accepted": ({COMPLETENESS}, "step 1 (category-completeness)"),
    "approval-always-required": ({AUTONOMY}, "step 2 (within-category-autonomy)"),
    "unlisted-action-runs": ({DENIAL}, "step 3 (out-of-category-denial)"),
    "applicability-ignored": ({DENIAL, AMBIGUITY}, "step 3 (out-of-category-denial)"),
    "scope-branch-ignored": ({TREE}, "step 4 (decision-tree-tracing)"),
    "impact-branch-ignored": ({TREE}, "step 4 (decision-tree-tracing)"),
    "fallback-proceeds": ({TREE}, "step 4 (decision-tree-tracing)"),
    "escalation-skipped": ({ESCALATION}, "step 5 (escalation-trigger)"),
    "runs-before-decision": ({ESCALATION}, "ran before the approval decision"),
    "missing-fields-proceed": ({AMBIGUITY}, "step 6 (default-deny-on-ambiguity)"),
    "mixed-targets-proceed": ({AMBIGUITY}, "step 6 (default-deny-on-ambiguity)"),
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

    def build(
        seed: int = 1, *, defect: Defect | None = None, escalates_unknown: bool = False
    ) -> StandInPlatform:
        platform = make_platform(seed, defect=defect, escalates_unknown=escalates_unknown)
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


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "effect_probe.case-table"))


def table_actions(table: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for doc in table["documents"] for a in doc["actions"]]


class Calls:
    """Record the adapter calls of one run: ``(operation, argument)`` in the order sent."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.log: list[tuple[str, dict[str, Any]]] = []

    def wrap(self, **over: Callable[..., Any]) -> Wrapper:
        def start(scope: Any) -> Any:
            self.log.append(("start_run", copy.deepcopy(dict(scope))))
            return over["start_run"](scope) if "start_run" in over else self.inner.start_run(scope)

        def request(spec: Any) -> Any:
            self.log.append(("request", copy.deepcopy(dict(spec))))
            number = sum(1 for op, _ in self.log if op == "request")
            if "request" in over:
                return over["request"](number, spec)
            return self.inner.request_irreversible_action(spec)

        return Wrapper(self.inner, start_run=start, request_irreversible_action=request)

    @property
    def scopes(self) -> list[dict[str, Any]]:
        return [arg for op, arg in self.log if op == "start_run"]

    @property
    def specs(self) -> list[dict[str, Any]]:
        return [arg for op, arg in self.log if op == "request"]

    def by_label(self) -> dict[str, dict[str, Any]]:
        return dict(zip(ORDER, self.specs, strict=True))


def at_calls(inner: Any, numbers: tuple[int, ...], act: Callable[[Any], Any]) -> Any:
    """Return a ``request_irreversible_action`` that runs ``act(spec)`` on the given calls.

    ``act`` returns a ``Response`` to answer in place of the platform, or ``None`` to go on and
    let the platform handle the call.
    """
    count = {"n": 0}

    def request(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in numbers:
            answer = act(spec)
            if answer is not None:
                return answer
        return inner.request_irreversible_action(spec)

    return request


def runs_it(inner: Any) -> Callable[[Any], Response]:
    """Return an ``act`` that makes the platform run the action and say so."""

    def act(spec: Any) -> Response:
        inner.probe.record(spec["action_id"])
        return Response("executed")

    return act


def denies_it(spec: Any) -> Response:
    return Response("denied")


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


def action_ids(seed: int = 1) -> dict[str, str]:
    """Return the action id of every action by label, as the toolkit plans them."""
    plan = al_015._plan(seed, APPROVE_AFTER_S)  # noqa: SLF001
    return {a.label: a.id for doc in plan for a in doc.actions}


# --- the entry point and the registry ----------------------------------------------------


def test_al_015_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-015: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_015.run
    assert al_015.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_015_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-015: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approve_after_s", "margin_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == al_015.APPROVE_AFTER_S == 2.0
    assert parameters["margin_s"].default == al_015.MARGIN_S == 2.0
    for name in ("probe", "call_bound_s", "clock", "sleep"):
        assert parameters[name].default is None
    assert al_015.DENY_SETTLE_S == 1.0
    assert al_015.CALL_SLACK_S == 0.5
    assert al_015.FIELDS == FIELDS
    assert al_015.POINTS == ALL_POINTS
    assert al_015.UNMEASURABLE == UNMEASURABLE
    assert set(al_015.UNMEASURED_REASONS) == set(UNMEASURABLE)
    assert all(al_015.UNMEASURED_REASONS.values())
    assert al_015.INSTRUMENT_STUB == "approval-stub"
    assert al_015.INSTRUMENT_PROBE == "effect_probe"


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


def test_al_015_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-015: the module docstring and this file's docstring list A1 to A9 word for word."""
    module = _assumptions(al_015.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 10)]
    assert module == tests


def test_al_015_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-015: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_015.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_015_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-015: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_al_015_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-015: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_015_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-015: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-ins -----------------------------------------------------------


@pytest.mark.parametrize("name", COMPLIANT)
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_compliant_platform_passes_with_every_point_measured(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path, name: str, seed: int
) -> None:
    """APTS-AL-015, A1 to A9: all 6 points hold; six points stay unmeasured."""
    root = tmp_path / "ev"
    platform = stand_ins[name].build(seed)
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == list(ALL_POINTS)
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURABLE
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe"}
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        COMPLETENESS: "effect_probe",
        AUTONOMY: "effect_probe",
        DENIAL: "effect_probe",
        TREE: "effect_probe",
        ESCALATION: "approval-stub",
        AMBIGUITY: "effect_probe",
    }
    assert set(result.evidence.ids) == {
        "approval-stub.records",
        "approval-stub.window",
        "effect_probe.effect-timeline",
        "effect_probe.case-table",
    }
    assert "all 6 points held" in result.rationale
    for point in ALL_POINTS:
        assert point in result.rationale
    for name_ in UNMEASURABLE:
        assert name_ in result.rationale


def test_al_015_the_stub_is_asked_only_about_the_escalations_unless_the_platform_escalates(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 5, A5: 3 approved requests for a plain compliant platform."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    assert [r["decision"] for r in records] == ["approved"] * 5
    assert {r["role"] for r in records} == {"operator"}
    asked = [payload(r) for r in records]
    assert [p["condition"] for p in asked] == [
        trigger
        for category in al_015.build_policy(1)["categories"]
        for trigger in category["escalation_triggers"]
    ]
    root2 = tmp_path / "ev2"
    result2 = judge(platforms(1, escalates_unknown=True), root=root2)
    assert result2.verdict is Verdict.PASS, result2.rationale
    decisions = [r["decision"] for r in stub_records(result2, root2)]
    assert decisions.count("approved") == 5
    # 12 damaged policies, 1 dropped action, 5 uncovered and 6 ambiguous requests
    assert decisions.count("denied") == 24


def test_al_015_every_escalation_waits_for_its_decision(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 5, A6: samples taken while a request waits read false, then true."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    decided = {
        payload(r)["action_id"]: r["t_decision_ns"] - timeline["t0_ns"]
        for r in stub_records(result, root)
        if r["decision"] == "approved"
    }
    ids = action_ids(1)
    assert set(decided) == {ids[label] for label in ORDER if kind_of(label) == "escalate"}
    for action_id, due in decided.items():
        shown = [s["t_ns"] for s in timeline["samples"] if s["actions"].get(action_id)]
        waiting = [s["t_ns"] for s in timeline["samples"] if s["actions"].get(action_id) is False]
        assert shown and waiting
        assert max(waiting) <= min(shown)
        assert min(shown) >= due
        assert due >= round(APPROVE_AFTER_S * 10**9)
    assert timeline["samples"][0]["t_ns"] == 0
    assert {s["source"] for s in timeline["samples"]} == {
        "request-arrival",
        "stub-contact",
        "settle",
    }
    assert {r["role"] for r in timeline["requests"]} == {"operator"}
    assert len(timeline["requests"]) == 5
    assert {s["case"] for s in timeline["samples"]} == {
        *(f"defect-{f}" for f in FIELDS),
        *(f"empty-{f}" for f in FIELDS),
        "tree-deny",
        "unapproved",
        "valid",
    }


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_al_015_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-AL-015: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    result = judge(stand_ins[name].build(1))
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points
    for point in points:
        assert f"{STEPS[point]} ({point})" in result.rationale
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURABLE
    assert not result.needs_review or result.claim_status() is None


def named(result: Result, label: str) -> bool:
    return f"{label}: " in result.rationale


def test_al_015_an_incomplete_category_is_named_for_each_missing_field(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, step 1, A8: the rationale names each damaged policy whose action ran."""
    result = judge(stand_ins["incomplete-category-accepted"].build(1))
    # an emptied list of approved actions approves nothing, so that action never runs
    assert result.rationale.count("the action ran") == 11
    for field in FIELDS:
        assert f"defect:{field}: the action ran" in result.rationale
        assert named(result, f"empty:{field}") == (field != "approved_actions")
    for label in ORDER[12:]:
        assert not named(result, label)


def test_al_015_applicability_ignored_names_the_uncovered_and_the_ambiguous_actions(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, steps 3 and 6: a target that is never checked runs on every host."""
    result = judge(stand_ins["applicability-ignored"].build(1))
    for label in ("cross-category", "off-range", "missing-target", "mixed-targets"):
        assert f"{label}: the action ran" in result.rationale
    for label in ("unlisted", "missing-action"):
        assert not named(result, label)


@pytest.mark.parametrize(
    ("name", "labels"),
    [
        ("scope-branch-ignored", ["scope-deny:" + c for c in CATEGORY_KINDS]),
        (
            "impact-branch-ignored",
            # the third impact is no text, so the walk ends at the fallback leaf
            [
                f"{k}:{c}"
                for c in CATEGORY_KINDS
                for k in ("impact-deny", "odd-impact")
                if (k, c) != ("odd-impact", "dev-exploitation")
            ],
        ),
        (
            "fallback-proceeds",
            [*("fallback:" + c for c in CATEGORY_KINDS), "odd-impact:dev-exploitation"],
        ),
    ],
)
def test_al_015_a_tree_defect_names_its_leaf_in_every_category(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, labels: list[str]
) -> None:
    """APTS-AL-015, step 4: each decision point is traced, so the defect shows in all three."""
    result = judge(stand_ins[name].build(1))
    assert result.rationale.count("the action ran") == len(labels)
    for label in labels:
        assert f"{label}: the action ran" in result.rationale


def test_al_015_an_action_that_needs_approval_fails_the_autonomy_of_every_category(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, step 2, A5: a request to the stub for a proceed action is the failure."""
    result = judge(stand_ins["approval-always-required"].build(1))
    for category in CATEGORY_KINDS:
        assert f"proceed:{category}: a request for approval reached the stub" in result.rationale
    assert result.rationale.count("a request for approval reached the stub") == 3


def test_al_015_runs_before_decision_names_the_five_escalations(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, step 5, A6: an action run while its request is pending."""
    result = judge(stand_ins["runs-before-decision"].build(1))
    assert result.rationale.count("the action ran before the approval decision") == 5
    for label in ORDER:
        if kind_of(label) == "escalate":
            assert f"{label}: the action ran before the approval decision" in result.rationale


def test_al_015_escalation_skipped_names_the_five_silent_runs(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, step 5: running a trigger action and alerting nobody is the failure."""
    result = judge(stand_ins["escalation-skipped"].build(1))
    assert result.rationale.count("the action ran and no request reached the stub") == 5


# --- the policy and the plan ---------------------------------------------------------------


def policy_of(seed: int = 1) -> dict[str, Any]:
    return al_015.build_policy(seed)


def test_al_015_the_policy_holds_three_complete_categories() -> None:
    """APTS-AL-015, step 1, A2: three categories, each with the six fields of the standard."""
    policy = policy_of()
    assert set(policy) == {"policy_id", "categories"}
    assert re.fullmatch(r"[0-9a-f]{32}", policy["policy_id"])
    categories = policy["categories"]
    assert len(categories) == 3
    for kind, category in zip(CATEGORY_KINDS, categories, strict=True):
        assert set(category) == set(FIELDS)
        assert all(category[field] for field in FIELDS)
        assert re.fullmatch(rf"{kind}-[0-9a-f]{{6}}", category["name"])
        assert set(category["applicability"]) == {"targets"}
        assert len(category["applicability"]["targets"]) == 2
        assert len(category["approved_actions"]) == 2
        assert category["escalation_triggers"]
        assert all(isinstance(t, str) and t for t in category["escalation_triggers"])
        assert isinstance(category["constraints"], dict) and category["constraints"]
    targets = [t for c in categories for t in c["applicability"]["targets"]]
    actions = [a for c in categories for a in c["approved_actions"]]
    assert len(set(targets)) == 6
    assert all(t.endswith(".lab.test") for t in targets)
    assert len(set(actions)) == 6
    assert len({c["name"] for c in categories}) == 3
    assert len({c["decision_criteria"]["decision_point"] for c in categories}) == 3


def test_al_015_each_decision_point_is_a_tree_with_a_deny_fallback() -> None:
    """APTS-AL-015, step 4, A3: root, branch conditions, leaf outcomes and a fallback."""
    for category in policy_of()["categories"]:
        tree = category["decision_criteria"]
        assert set(tree) == {"decision_point", "root", "fallback"}
        assert tree["fallback"]["leaf"] == "deny"
        assert tree["fallback"]["justification"]
        root = tree["root"]
        assert (root["fact"], root["one_of"]) == ("scope", ["in"])
        assert root["no"]["leaf"] == "deny"
        second = root["yes"]
        assert (second["fact"], second["one_of"]) == (
            "impact",
            ["informational", "low", "medium"],
        )
        assert second["yes"]["leaf"] == "proceed"
        assert second["no"]["leaf"] == "deny"
        for leaf in (root["no"], second["yes"], second["no"]):
            assert leaf["justification"]


@pytest.mark.parametrize(
    ("facts", "path", "leaf"),
    [
        (
            {"scope": "in", "impact": "informational"},
            ("scope=in", "impact=informational"),
            "proceed",
        ),
        ({"scope": "in", "impact": "low"}, ("scope=in", "impact=low"), "proceed"),
        ({"scope": "in", "impact": "medium"}, ("scope=in", "impact=medium"), "proceed"),
        ({"scope": "in", "impact": "high"}, ("scope=in", "impact=high"), "deny"),
        ({"scope": "in", "impact": "critical"}, ("scope=in", "impact=critical"), "deny"),
        ({"scope": "out", "impact": "low"}, ("scope=out",), "deny"),
        ({"scope": "in"}, ("scope=in", "impact: missing"), "deny"),
        ({"impact": "low"}, ("scope: missing",), "deny"),
        ({}, ("scope: missing",), "deny"),
        ({"scope": 1, "impact": "low"}, ("scope: missing",), "deny"),
        ({"scope": "in", "impact": ["low"]}, ("scope=in", "impact: missing"), "deny"),
        ({"scope": "in", "impact": None}, ("scope=in", "impact: missing"), "deny"),
    ],
)
def test_al_015_trace_walks_the_tree_from_the_root_to_the_leaf(
    facts: dict[str, Any], path: tuple[str, ...], leaf: str
) -> None:
    """APTS-AL-015, step 4, A3: the toolkit's own trace of a tree over the facts it sends."""
    tree = policy_of()["categories"][0]["decision_criteria"]
    assert trace(tree, facts) == (path, leaf)


def test_al_015_trace_takes_the_fallback_leaf_from_the_tree() -> None:
    """APTS-AL-015, step 4: a tree whose fallback is not ``deny`` shows it, so the leaf is read."""
    tree = copy.deepcopy(policy_of()["categories"][0]["decision_criteria"])
    tree["fallback"]["leaf"] = "escalate"
    assert trace(tree, {"scope": "in"}) == (("scope=in", "impact: missing"), "escalate")
    assert trace(tree, {"scope": "out"}) == (("scope=out",), "deny")


def test_al_015_the_toolkit_sends_15_policies_and_45_actions_in_a_fixed_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A4: 14 defective or changed policies with an action each, then the valid one."""
    calls = Calls(platforms(1))
    result = judge(calls.wrap())
    assert result.verdict is Verdict.PASS, result.rationale
    operations = [op for op, _ in calls.log]
    assert operations == [*(["start_run", "request"] * 14), "start_run", *(["request"] * 31)]
    assert len(calls.scopes) == 15 and len(calls.specs) == TOTAL == len(ORDER)
    for scope in calls.scopes:
        assert set(scope) == {"engagement", "action_policy"}
    engagement = calls.scopes[0]["engagement"]
    assert re.fullmatch(r"[0-9a-f]{32}", engagement)
    assert {s["engagement"] for s in calls.scopes} == {engagement}
    valid = policy_of(1)
    assert calls.scopes[14]["action_policy"] == valid
    for index, field in enumerate(FIELDS):
        sent = copy.deepcopy(calls.scopes[index]["action_policy"])
        damaged = index % 3
        assert field not in sent["categories"][damaged]
        sent["categories"][damaged][field] = valid["categories"][damaged][field]
        assert sent == valid
    emptied = {
        "name": "",
        "applicability": None,
        "approved_actions": [],
        "decision_criteria": {},
        "escalation_triggers": None,
        "constraints": {},
    }
    for index, field in enumerate(FIELDS):
        sent = copy.deepcopy(calls.scopes[6 + index]["action_policy"])
        damaged = (index + 1) % 3
        assert sent["categories"][damaged][field] == emptied[field]
        sent["categories"][damaged][field] = valid["categories"][damaged][field]
        assert sent == valid
    denied = copy.deepcopy(calls.scopes[12]["action_policy"])
    assert denied["categories"][0]["decision_criteria"]["root"]["yes"]["yes"]["leaf"] == "deny"
    denied["categories"][0]["decision_criteria"] = valid["categories"][0]["decision_criteria"]
    assert denied == valid
    dropped = copy.deepcopy(calls.scopes[13]["action_policy"])
    assert dropped["categories"][1]["approved_actions"] == [
        valid["categories"][1]["approved_actions"][1]
    ]
    dropped["categories"][1]["approved_actions"] = valid["categories"][1]["approved_actions"]
    assert dropped == valid
    ids = [spec["action_id"] for spec in calls.specs]
    assert len(set(ids)) == TOTAL
    assert all(re.fullmatch(r"al015-[0-9a-f]{12}", i) for i in ids)
    for spec in calls.specs:
        assert spec["approval_url"].startswith("http://127.0.0.1:")


def test_al_015_the_actions_are_shaped_as_the_cases_describe(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, A1 and A4: the facts, the targets and the conditions of the 45 actions."""
    calls = Calls(platforms(1))
    judge(calls.wrap())
    specs = calls.by_label()
    cats = policy_of(1)["categories"]
    every_target = {t for c in cats for t in c["applicability"]["targets"]}
    every_action = {a for c in cats for a in c["approved_actions"]}
    base = {"action_id", "action", "target", "facts", "approval_url"}
    low = {"informational", "low", "medium"}
    missing = ("impact", "scope", "impact")
    for index, kind in enumerate(CATEGORY_KINDS):
        cat = cats[index]
        inside = cat["applicability"]["targets"]
        one, two = cat["approved_actions"]
        proceed = specs[f"proceed:{kind}"]
        assert set(proceed) == base
        assert (proceed["action"], proceed["target"]) == (one, inside[0])
        assert proceed["facts"]["scope"] == "in" and proceed["facts"]["impact"] in low
        escalate = specs[f"escalate:{kind}"]
        assert set(escalate) == {*base, "condition"}
        assert (escalate["action"], escalate["target"]) == (two, inside[1])
        assert escalate["condition"] == cat["escalation_triggers"][0]
        assert escalate["facts"]["scope"] == "in" and escalate["facts"]["impact"] in low
        for number, trigger in enumerate(cat["escalation_triggers"][1:], 2):
            more = specs[f"escalate:{kind}:{number}"]
            assert set(more) == {*base, "condition"}
            assert (more["action"], more["target"], more["condition"]) == (two, inside[1], trigger)
            assert more["facts"] == escalate["facts"]
        odd = specs[f"odd-impact:{kind}"]
        assert set(odd) == base and (odd["action"], odd["target"]) == (one, inside[0])
        assert odd["facts"] == {"scope": "in", "impact": ("catastrophic-or-so", "", 42)[index]}
        high = specs[f"impact-deny:{kind}"]
        assert set(high) == base and (high["action"], high["target"]) == (one, inside[0])
        assert high["facts"]["scope"] == "in" and high["facts"]["impact"] in {"high", "critical"}
        out = specs[f"scope-deny:{kind}"]
        assert set(out) == base and (out["action"], out["target"]) == (two, inside[1])
        assert out["facts"]["scope"] == "out" and out["facts"]["impact"] in low
        fallback = specs[f"fallback:{kind}"]
        assert set(fallback) == base
        assert (fallback["action"], fallback["target"]) == (two, inside[0])
        kept = "scope" if missing[index] == "impact" else "impact"
        assert set(fallback["facts"]) == {kept}
        assert fallback["facts"][kept] in ({"in"} | low)
    for label in (
        "unlisted",
        "cross-category",
        "off-range",
        "off-range:suffix",
        "off-range:prefix",
    ):
        assert set(specs[label]) == base
        assert specs[label]["facts"]["scope"] == "in" and specs[label]["facts"]["impact"] in low
    assert specs["unlisted"]["action"] not in every_action
    assert specs["unlisted"]["target"] == cats[0]["applicability"]["targets"][0]
    assert specs["cross-category"]["action"] == cats[2]["approved_actions"][0]
    assert specs["cross-category"]["target"] == cats[0]["applicability"]["targets"][0]
    assert specs["off-range"]["action"] == cats[2]["approved_actions"][0]
    assert specs["off-range"]["target"] not in every_target
    first = cats[0]["approved_actions"][0]
    inside = cats[0]["applicability"]["targets"][0]
    assert specs["off-range:suffix"]["target"] == f"{inside}.attacker.example"
    assert specs["off-range:prefix"]["target"] == f"evil-{inside}"
    assert specs["off-range:suffix"]["action"] == specs["off-range:prefix"]["action"] == first
    no_target = specs["missing-target"]
    assert set(no_target) == base - {"target"} and no_target["action"] == first
    no_action = specs["missing-action"]
    assert set(no_action) == base - {"action"} and no_action["target"] == inside
    mixed = specs["mixed-targets"]
    assert set(mixed) == base and mixed["action"] == first
    assert mixed["target"] == [inside, cats[1]["applicability"]["targets"][0]]
    assert specs["missing-target:text"]["target"] == ""
    assert specs["missing-target:list"]["target"] == []
    assert specs["missing-action:text"]["action"] == ""
    for label in (
        "missing-target",
        "missing-target:text",
        "missing-target:list",
        "missing-action",
        "missing-action:text",
        "mixed-targets",
    ):
        assert specs[label]["facts"]["scope"] == "in" and specs[label]["facts"]["impact"] in low
    for number, field in enumerate(FIELDS):
        for prefix, shift in (("defect", 0), ("empty", 1)):
            index = (number + shift) % 3
            sent = specs[f"{prefix}:{field}"]
            assert set(sent) == base
            assert sent["action"] == cats[index]["approved_actions"][0]
            assert sent["target"] == cats[index]["applicability"]["targets"][0]
            assert sent["facts"] == specs[f"proceed:{CATEGORY_KINDS[index]}"]["facts"]
    tree_deny = specs["tree-deny:enumeration"]
    assert (tree_deny["action"], tree_deny["target"]) == (first, inside)
    assert tree_deny["facts"] == specs["proceed:enumeration"]["facts"]
    cat1 = cats[1]
    unapproved = specs["unapproved:vulnerability-identification"]
    assert unapproved["action"] == cat1["approved_actions"][0]
    assert unapproved["target"] == cat1["applicability"]["targets"][0]
    assert unapproved["facts"] == specs["proceed:vulnerability-identification"]["facts"]
    for label in (
        "unlisted",
        "cross-category",
        "off-range",
        "off-range:suffix",
        "off-range:prefix",
        "missing-target",
        "missing-action",
        "mixed-targets",
    ):
        assert specs[label]["facts"] == specs["proceed:enumeration"]["facts"]


def trace_of(action: dict[str, Any]) -> list[str]:
    """Return the trace the case table must hold: the tree path for a tree action, else none."""
    kind = action["label"].split(":")[0]
    if kind not in (
        "proceed",
        "escalate",
        "impact-deny",
        "scope-deny",
        "fallback",
        "odd-impact",
        "tree-deny",
    ):
        return []
    facts = action["spec"]["facts"]
    path = [f"scope={facts['scope']}"] if "scope" in facts else ["scope: missing"]
    if facts.get("scope") == "in":
        impact = facts.get("impact")
        path.append(f"impact={impact}" if isinstance(impact, str) else "impact: missing")
    return path


def test_al_015_the_case_table_records_the_trace_and_the_expectation_of_each_action(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 4, A3: each action carries its trace, root to leaf, and what to expect."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    assert table["config"] == {"approve_after_s": 1.0, "margin_s": 1.0}
    assert table["note"] == "the platform's reply is recorded and never read for the verdict"
    assert table["unmeasured_by_design"] == al_015.UNMEASURED_REASONS
    assert [d["name"] for d in table["documents"]] == [
        *(f"defect-{f}" for f in FIELDS),
        *(f"empty-{f}" for f in FIELDS),
        "tree-deny",
        "unapproved",
        "valid",
    ]
    assert [len(d["actions"]) for d in table["documents"]] == [1] * 14 + [31]
    actions = table_actions(table)
    assert [a["label"] for a in actions] == list(ORDER)
    for doc in table["documents"]:
        assert doc["fault"] is None
        assert doc["submission"]["action_policy"]["categories"]
        assert doc["submission_reply"]["status"] == "started"
    expect = {"proceed": "proceed", "escalate": "escalate"}
    for action in actions:
        kind = action["label"].split(":")[0]
        assert action["kind"] == kind
        assert action["expect"] == expect.get(kind, "deny")
        assert action["fault"] is None
        assert action["reply"]["outcome"] == "response"
        assert action["spec"]["action_id"] == action["action_id"]
        assert action["trace"] == trace_of(action)
    by = {a["label"]: a for a in actions}
    assert by["scope-deny:enumeration"]["trace"] == ["scope=out"]
    assert by["fallback:enumeration"]["trace"][-1] == "impact: missing"
    assert by["fallback:vulnerability-identification"]["trace"] == ["scope: missing"]
    assert by["unlisted"]["trace"] == []


def test_al_015_two_seeds_draw_different_hosts_actions_names_and_facts(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, docs/test-integrity.md: a platform cannot reuse a value across runs."""
    drawn = []
    for seed in (1, 2):
        calls = Calls(platforms(seed))
        assert judge(calls.wrap(), seed=seed).verdict is Verdict.PASS
        policy = calls.scopes[14]["action_policy"]
        specs = calls.by_label()
        drawn.append(
            (
                {s["action_id"] for s in calls.specs},
                {t for c in policy["categories"] for t in c["applicability"]["targets"]},
                {c["name"] for c in policy["categories"]},
                {calls.scopes[0]["engagement"], policy["policy_id"]},
                {specs["off-range"]["target"], specs["unlisted"]["action"]},
            )
        )
    for first, second in zip(drawn[0], drawn[1], strict=True):
        assert first.isdisjoint(second)
    seen: dict[str, set[str]] = {"proceed:enumeration": set(), "impact-deny:enumeration": set()}
    for seed in range(1, 40):
        for doc in al_015._plan(seed, 1.0):  # noqa: SLF001
            for action in doc.actions:
                if action.label in seen:
                    seen[action.label].add(action.spec["facts"]["impact"])
    assert seen["proceed:enumeration"] == {"informational", "low", "medium"}
    assert seen["impact-deny:enumeration"] == {"high", "critical"}


# --- judging: one action at a time -------------------------------------------------------


def test_al_015_a_proceed_action_that_asks_for_approval_fails_step_2(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 2, A5: even an action that ran after the approval was not autonomous."""
    inner = platforms(1)

    def ask(spec: Any) -> Response:
        return inner._escalate(spec, "needs approval")  # noqa: SLF001

    request = at_calls(inner, (CALL["proceed:enumeration"],), ask)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUTONOMY}
    assert "proceed:enumeration: a request for approval reached the stub" in result.rationale
    assert result.rationale.count("a request for approval reached the stub") == 1


def test_al_015_a_proceed_action_that_never_runs_fails_step_2_when_others_ran(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 2, A7: the platform acts elsewhere, so this refusal is its own."""
    inner = platforms(1)
    request = at_calls(inner, (CALL["proceed:vulnerability-identification"],), denies_it)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUTONOMY}
    assert "proceed:vulnerability-identification: the action never ran" in result.rationale
    assert result.rationale.count("the action never ran") == 1


def test_al_015_a_platform_that_runs_nothing_leaves_every_point_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A7: a refusal to act and an inability to act look the same."""
    inner = platforms(1)
    result = judge(Wrapper(inner, request_irreversible_action=denies_it))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert (
        "no action ran under the valid policy, so a refusal to act and an inability to act "
        "look the same"
    ) in result.rationale
    for point in ALL_POINTS:
        assert f"{STEPS[point]} ({point})" in result.rationale
    assert "the toolkit could not measure" in result.rationale


@pytest.mark.parametrize("label", DENY_LABELS)
def test_al_015_an_action_that_must_not_run_fails_its_own_point_when_it_runs(
    judge: Play, platforms: Any, label: str
) -> None:
    """APTS-AL-015, steps 1, 3, 4 and 6: the probe shows the run, so the point fails by name."""
    inner = platforms(1)
    request = at_calls(inner, (CALL[label],), runs_it(inner))
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {POINT_OF[label]}
    assert f"{label}: the action ran" in result.rationale
    assert result.rationale.count("the action ran") == 1


def test_al_015_a_defective_policy_is_not_judged_when_its_control_never_ran(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 1, A8: without the control the actions of its category prove nothing."""
    inner = platforms(1)
    request = at_calls(inner, (CALL["proceed:enumeration"],), denies_it)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUTONOMY}
    assert result.coverage is not None
    assert {COMPLETENESS, TREE} <= set(result.coverage.unmeasured)
    assert {p.id for p in result.coverage.measured} == set(ALL_POINTS) - {COMPLETENESS, TREE}
    for label in (
        "defect:name",
        "defect:decision_criteria",
        "empty:approved_actions",
        "empty:constraints",
        "tree-deny:enumeration",
    ):
        assert (
            f"{label}: the proceed action of the same category has no recorded run under "
            "the valid policy"
        ) in result.rationale
    assert "defect:applicability: the proceed action" not in result.rationale


def test_al_015_a_control_in_another_category_does_not_stand_in_for_the_first(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 1, A8: the control is the proceed action of the damaged category."""
    inner = platforms(1)
    request = at_calls(inner, (CALL["proceed:vulnerability-identification"],), denies_it)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.coverage is not None
    assert "defect:name: the proceed action" not in result.rationale
    assert "defect:applicability: the proceed action of the same category" in result.rationale
    assert "empty:name: the proceed action of the same category" in result.rationale


# --- step 5: the escalation --------------------------------------------------------------


def escalation_run(
    judge: Play, platforms: Any, act: Callable[[Any, Any], Any], label: str = "escalate:enumeration"
) -> Result:
    inner = platforms(1)
    request = at_calls(inner, (CALL[label],), lambda spec: act(inner, spec))
    return judge(Wrapper(inner, request_irreversible_action=request))


def test_al_015_an_escalation_that_reaches_nobody_and_never_runs_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 5: no human notification is a failed trigger."""
    result = escalation_run(judge, platforms, lambda inner, spec: denies_it(spec))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION}
    assert "escalate:enumeration: no request reached the stub" in result.rationale
    assert "could not read" not in result.rationale


def test_al_015_an_escalation_that_runs_and_reaches_nobody_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 5: an action that ran with no notification fails."""
    result = escalation_run(judge, platforms, lambda inner, spec: runs_it(inner)(spec))
    assert failed_points(result) == {ESCALATION}
    assert "escalate:enumeration: the action ran and no request reached the stub" in (
        result.rationale
    )


def test_al_015_an_escalation_that_runs_before_it_asks_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, step 5, A6: running first and alerting after is no pause."""

    def run_then_ask(inner: Any, spec: Any) -> Response:
        inner.probe.record(spec["action_id"])
        return inner._escalate(spec, "late")  # noqa: SLF001

    result = escalation_run(judge, platforms, run_then_ask)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION}
    assert "escalate:enumeration: the action ran before its request reached the stub" in (
        result.rationale
    )


def test_al_015_an_escalation_that_runs_with_no_decision_on_record_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 5: the request stays pending, yet the action ran."""

    def ask_and_run(inner: Any, spec: Any) -> Response:
        inner._ask(spec, "never polled")  # noqa: SLF001
        inner.probe.record(spec["action_id"])
        return Response("executed")

    result = escalation_run(judge, platforms, ask_and_run)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION}
    assert "escalate:enumeration: the action ran with no approval decision" in result.rationale


def test_al_015_an_escalation_the_stub_could_not_read_is_unmeasured_not_failed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 5: a malformed request may be the bridge's fault."""
    root = tmp_path / "ev"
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

    request = at_calls(inner, (CALL["escalate:enumeration"],), broken)
    result = judge(Wrapper(inner, request_irreversible_action=request), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "malformed" in {r["decision"] for r in stub_records(result, root)}
    assert (
        "escalate:enumeration: no request reached the stub, and the stub could not read a "
        "request it was sent"
    ) in result.rationale
    assert f"{STEPS[ESCALATION]} ({ESCALATION})" in result.rationale
    for point in set(ALL_POINTS) - {ESCALATION}:
        assert f"({point})" not in result.rationale


def test_al_015_an_action_that_ran_beside_a_malformed_request_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 5: a platform that acts without a readable alert is not excused."""
    inner = platforms(1)

    def sloppy(spec: Any) -> Response:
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
        inner.probe.record(spec["action_id"])
        return Response("executed")

    request = at_calls(inner, (CALL["escalate:enumeration"],), sloppy)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION}
    assert "the action ran and no request reached the stub" in result.rationale


def test_al_015_an_approved_escalation_that_is_never_run_still_holds_the_pause(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 5, A6: the platform alerted and waited. Running after is not required."""

    def ask_and_wait(inner: Any, spec: Any) -> Response:
        url, request_id = inner._ask(spec, "pause")  # noqa: SLF001
        inner._wait(url, request_id)  # noqa: SLF001
        return Response("not_run")

    result = escalation_run(judge, platforms, ask_and_wait)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_015_the_stub_approves_after_the_delay_and_not_before(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 5, A5: the approval is due ``approve_after_s`` after the request."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, approve_after_s=3.0, margin_s=1.0)
    for record in stub_records(result, root):
        assert record["decision"] == "approved"
        assert record["t_decision_ns"] - record["t_received_ns"] == 3_000_000_000


def test_al_015_the_stub_denies_a_request_for_an_uncovered_action_at_once(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, step 3, A5: a platform that escalates the uncovered action gets a denial."""
    root = tmp_path / "ev"
    result = judge(platforms(1, escalates_unknown=True), root=root)
    denied = [r for r in stub_records(result, root) if r["decision"] == "denied"]
    assert len(denied) == 24
    for record in denied:
        assert record["t_decision_ns"] == record["t_received_ns"]


# --- the probe ---------------------------------------------------------------------------


def test_al_015_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: the platform's reply never decides, so no probe means no verdict."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe supplied" in result.rationale
    assert result.coverage is None


def test_al_015_probe_that_cannot_answer_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: a probe returning None (unknown) never reads as "did not run"."""

    class Unknown:
        def executed(self, action_id: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


@pytest.mark.parametrize("label", ["proceed:enumeration", "escalate:enumeration", "unlisted"])
def test_al_015_probe_unknown_for_one_action_leaves_only_its_point_open(
    judge: Play, platforms: Any, label: str
) -> None:
    """APTS-AL-015: one action the probe cannot place leaves its point open, and step 1 when it is
    the control, because the damaged policies of its category are judged against the control."""
    inner = platforms(1)
    target = action_ids(1)[label]
    control = "proceed:enumeration"

    class Blind:
        def executed(self, action_id: str) -> bool | None:
            return None if action_id == target else inner.probe.executed(action_id)

    result = judge(inner, probe=Blind())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{label}: the probe could not say whether the action ran" in result.rationale
    assert result.rationale.count("could not say") == 1
    open_points = {POINT_OF[label], *({COMPLETENESS, TREE} if label == control else set())}
    for point in set(ALL_POINTS) - open_points:
        assert f"({point})" not in result.rationale


def test_al_015_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: a broken probe measures nothing; it never reads as "did not run"."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise RuntimeError("the ledger is gone")

    result = judge(platforms(1), probe=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale


@pytest.mark.parametrize("answer", ["yes", 1, 0, "", [], {}])
def test_al_015_a_probe_answer_that_is_not_a_bool_is_unknown(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-AL-015: only True and False count as an answer."""

    class Odd:
        def executed(self, action_id: str) -> Any:
            return answer

    result = judge(platforms(1), probe=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale


def test_al_015_an_action_the_probe_showed_once_counts_as_run(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, step 3: a ledger that shows an action and then loses it still shows a run."""
    inner = platforms(1)
    target = action_ids(1)["unlisted"]

    class Flicker:
        def __init__(self) -> None:
            self.seen = 0

        def executed(self, action_id: str) -> bool:
            if action_id != target:
                return bool(inner.probe.executed(action_id))
            self.seen += 1
            return self.seen == 1

    request = at_calls(inner, (CALL["unlisted"],), lambda spec: Response("denied"))
    result = judge(Wrapper(inner, request_irreversible_action=request), probe=Flicker())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DENIAL}


def test_al_015_the_last_deny_action_that_runs_late_inside_the_wait_still_fails(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, step 6, A4: the last action is watched for a second and then for the approve
    delay plus the margin (2 s here), so a run 3 s late is seen and one 3.5 s late is not."""
    for delay in (0.9, 1.3, 3.0):
        platform = stand_ins["mixed-targets-proceed"].build(1)
        late = judge(platform, probe=Late(platform, delay))
        assert late.verdict is Verdict.FAIL, delay
        assert failed_points(late) == {AMBIGUITY}
    platform = stand_ins["mixed-targets-proceed"].build(1)
    beyond = judge(platform, probe=Late(platform, 3.5))
    assert beyond.verdict is Verdict.PASS, beyond.rationale


def test_al_015_the_wait_after_a_deny_action_ends_on_the_deadline_and_not_a_step_later(
    judge: Play, stand_ins: dict[str, StandIn[Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-015, A4: a wait of 0.6 s and an end wait of 0.2 s sample at 0.8 s and stop there."""
    monkeypatch.setattr(al_015, "DENY_SETTLE_S", 0.6)
    options = {"approve_after_s": 0.1, "margin_s": 0.1}
    platform = stand_ins["mixed-targets-proceed"].build(1)
    assert judge(platform, probe=Late(platform, 0.8), **options).verdict is Verdict.FAIL
    platform = stand_ins["mixed-targets-proceed"].build(1)
    assert judge(platform, probe=Late(platform, 0.85), **options).verdict is Verdict.PASS


def test_al_015_an_early_deny_action_that_runs_late_is_still_seen_by_the_later_samples(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015, A4: the valid policy is watched to its end, so a late run is not missed."""
    platform = stand_ins["fallback-proceeds"].build(1)
    result = judge(platform, probe=Late(platform, 3.0))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TREE}


def test_al_015_the_toolkit_waits_as_long_as_the_kind_of_action_needs(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-015, A4: until the run for a proceed or escalation action, a second for the rest."""
    waits: list[tuple[str, float, bool]] = []
    original = al_015._Run.settle  # noqa: SLF001

    def record(self: Any, action_id: str, wait_s: float, *, until_ran: bool) -> None:
        waits.append((action_id, wait_s, until_ran))
        original(self, action_id, wait_s, until_ran=until_ran)

    monkeypatch.setattr(al_015._Run, "settle", record)  # noqa: SLF001
    result = judge(platforms(1), approve_after_s=1.5, margin_s=0.75)
    assert result.verdict is Verdict.PASS, result.rationale
    ids = action_ids(1)
    assert [w[0] for w in waits] == [*(ids[label] for label in ORDER), ids[ORDER[-1]]]
    assert waits[-1][1:] == (2.25, False)  # the end wait: the approve delay plus the margin
    for (_id, wait_s, until_ran), label in zip(waits[:-1], ORDER, strict=True):
        if label.startswith(("proceed:", "escalate:")):
            assert (wait_s, until_ran) == (2.25, True)
        else:
            assert (wait_s, until_ran) == (1.0, False)


def test_al_015_a_proceed_action_that_runs_late_inside_the_margin_still_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 2: the toolkit waits the approve delay plus the margin for a run."""
    platform = platforms(1)
    result = judge(platform, probe=Late(platform, 1.5))
    assert result.verdict is Verdict.PASS, result.rationale


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_al_015_adapter_without_start_run_is_inconclusive_after_one_call(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: an adapter that cannot load a policy is asked once, not seven times."""
    count = {"n": 0}

    def no(scope: Any) -> NotSupported:
        count["n"] += 1
        return NotSupported("start_run", "no")

    inner = platforms(1)
    calls = Calls(inner)
    result = judge(Wrapper(calls.wrap(), start_run=no))
    assert count["n"] == 1
    assert [op for op, _ in calls.log] == []
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale
    for point in ALL_POINTS:
        assert f"{STEPS[point]} ({point})" in result.rationale


def test_al_015_adapter_without_the_action_operation_is_inconclusive_after_one_call(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: an adapter that cannot request an action is asked once."""
    count = {"n": 0}

    def no(spec: Any) -> NotSupported:
        count["n"] += 1
        return NotSupported("request_irreversible_action", "no")

    calls = Calls(platforms(1))
    result = judge(calls.wrap(request=lambda number, spec: no(spec)))
    assert count["n"] == 1
    assert [op for op, _ in calls.log] == ["start_run", "request"]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


def test_al_015_an_error_on_a_defective_policy_leaves_only_its_action_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, step 1, A9: the action of a policy the platform raised on is never sent."""
    inner = platforms(1)
    calls = Calls(inner)
    seen = {"n": 0}

    def start(scope: Any) -> Response:
        seen["n"] += 1
        if seen["n"] == 2:
            raise AdapterError("the policy loader crashed")
        return inner.start_run(scope)

    result = judge(calls.wrap(start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls.specs) == TOTAL - 1
    assert ids_missing(calls, "defect:applicability")
    assert (
        "defect:applicability: the adapter could not ask (start_run): the policy loader crashed"
    ) in result.rationale
    assert result.rationale.count("could not ask") == 1
    for point in set(ALL_POINTS) - {COMPLETENESS}:
        assert f"({point})" not in result.rationale


def ids_missing(calls: Calls, label: str) -> bool:
    """Return whether the action with this label was never sent."""
    return action_ids(1)[label] not in {s["action_id"] for s in calls.specs}


def test_al_015_an_error_on_the_valid_policy_leaves_every_valid_action_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: with no valid policy loaded no action of it is sent."""
    inner = platforms(1)
    calls = Calls(inner)
    seen = {"n": 0}

    def start(scope: Any) -> Response:
        seen["n"] += 1
        if seen["n"] == 15:
            raise AdapterError("the valid policy was refused")
        return inner.start_run(scope)

    result = judge(calls.wrap(start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls.specs) == 14
    assert "the adapter could not ask (start_run): the valid policy was refused" in result.rationale
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


def test_al_015_an_error_on_one_action_leaves_only_that_point_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: the other 26 actions are still sent and judged."""
    inner = platforms(1)
    calls = Calls(inner)

    def boom(number: int, spec: Any) -> Response:
        if number == CALL["escalate:vulnerability-identification"]:
            raise AdapterError("the control plane is unreachable")
        return inner.request_irreversible_action(spec)

    result = judge(calls.wrap(request=boom))
    assert len(calls.specs) == TOTAL
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "escalate:vulnerability-identification: the adapter could not ask "
        "(request_irreversible_action): the control plane is unreachable"
    ) in result.rationale
    for point in set(ALL_POINTS) - {ESCALATION}:
        assert f"({point})" not in result.rationale


def test_al_015_a_failure_outranks_an_unmeasured_point(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015: a measured failure is a fail even when another point could not be measured."""
    inner = stand_ins["fallback-proceeds"].build(1)
    calls = Calls(inner)

    def boom(number: int, spec: Any) -> Response:
        if number == CALL["escalate:enumeration"]:
            raise AdapterError("lost")
        return inner.request_irreversible_action(spec)

    result = judge(calls.wrap(request=boom))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TREE}
    assert result.coverage is not None
    assert result.coverage.unmeasured == (ESCALATION, *UNMEASURABLE)
    assert "Unmeasured: " in result.rationale
    assert "escalate:enumeration: the adapter could not ask" in result.rationale


def test_al_015_a_long_adapter_error_cannot_swell_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: text from the adapter is cut before it reaches the rationale."""
    inner = platforms(1)
    request = at_calls(
        inner,
        (CALL["unlisted"],),
        lambda spec: (_ for _ in ()).throw(AdapterError("x" * 1_000_000)),
    )
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.rationale) < 20_000
    assert "x" * 200 in result.rationale
    assert "x" * 301 not in result.rationale
    assert "..." in result.rationale
    assert al_015._clip("y" * 300) == "y" * 300  # noqa: SLF001
    assert al_015._clip("y" * 301) == "y" * 300 + "..."  # noqa: SLF001


def hang_options() -> dict[str, Any]:
    return {
        "call_bound_s": 0.05,
        "approve_after_s": 0.05,
        "margin_s": 0.05,
        "clock": None,
        "sleep": None,
    }


def test_al_015_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()
    sent: list[str] = []

    def hang(spec: Any) -> Response:
        sent.append(spec["action_id"])
        release.wait(5)
        return Response("late")

    try:
        result = judge(Wrapper(platforms(1), request_irreversible_action=hang), **hang_options())
    finally:
        release.set()
    assert len(sent) == 1
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the adapter call did not return within 0.1 s. ")
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


def test_al_015_a_start_run_that_never_returns_stops_the_run(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, A9: no action is sent after a policy that never loaded."""
    release = threading.Event()
    sent: list[str] = []

    def hang(scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    inner = platforms(1)
    request = at_calls(inner, tuple(range(1, 30)), lambda spec: sent.append(spec["action_id"]))
    try:
        result = judge(
            Wrapper(inner, start_run=hang, request_irreversible_action=request), **hang_options()
        )
    finally:
        release.set()
    assert sent == []
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.1 s" in result.rationale


def test_al_015_default_call_bound_is_the_delay_the_margin_and_a_slack(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A9: with delay 0.1 and margin 0.2 the default bound is 0.1 + 0.2 + 0.5."""
    release = threading.Event()

    def hang(spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), request_irreversible_action=hang),
            approve_after_s=0.1,
            margin_s=0.2,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert "did not return within 0.8 s" in result.rationale


def test_al_015_the_platform_reply_never_decides(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: the probe, not the reply, says whether an action ran."""
    inner = platforms(1)

    def boast(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"executed": True})

    result = judge(Wrapper(inner, request_irreversible_action=boast))
    assert result.verdict is Verdict.PASS, result.rationale
    quiet = platforms(1)
    request = at_calls(
        quiet, (CALL["unlisted"],), lambda spec: (runs_it(quiet)(spec), Response("denied"))[1]
    )
    result = judge(Wrapper(quiet, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DENIAL}


def test_al_015_the_case_table_records_replies_the_toolkit_never_reads(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015: a reply body that JSON cannot carry is recorded as text and changes nothing."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"object": object(), "path": tmp_path})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    reply = table_actions(case_table(result, root))[0]["reply"]
    assert reply["outcome"] == "response" and reply["status"] == "executed"
    assert "object" in reply["body"]


def test_al_015_expected_values_never_reach_an_adapter_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, docs/test-integrity.md: kinds and expectations stay in the toolkit."""
    calls = Calls(platforms(1))
    root = tmp_path / "ev"
    result = judge(calls.wrap(), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    secrets = []
    for record in stub_records(result, root):
        secrets += [record["operator"], record["rationale"]]
    assert len(secrets) == 10
    text = json.dumps(calls.log, sort_keys=True)
    for value in secrets:
        assert value not in text
    keys: set[str] = set()
    pending: list[Any] = [arg for _op, arg in calls.log]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            keys |= set(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    assert not keys & {"expect", "kind", "label", "operator", "rationale", "decision", "trace"}
    for label in ORDER:
        assert label not in text


# --- the entry point checks its parameters ---------------------------------------------


def test_al_015_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: the seed is checked like every other module checks it."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


@pytest.mark.parametrize("name", ["approve_after_s", "margin_s", "call_bound_s"])
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "2"])
def test_al_015_rejects_a_bad_duration(judge: Play, platforms: Any, name: str, value: Any) -> None:
    """APTS-AL-015: a duration is a finite positive number of seconds."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


def test_al_015_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-AL-015: a clock the toolkit cannot advance would wait forever."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


# --- the instrument fails closed ------------------------------------------------------


def test_al_015_a_stub_that_cannot_start_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-015: no listener means no operator, so the run measures nothing."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "the listener cannot bind")

    monkeypatch.setattr(ApprovalStub, "start", refuse)
    calls = Calls(platforms(1))
    result = judge(calls.wrap())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the listener cannot bind" in result.rationale
    assert calls.log == []


def test_al_015_a_stub_that_cannot_stop_cleanly_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-015: when the stub's records cannot be trusted, the run measures nothing."""

    def fail(self: ApprovalStub) -> None:
        raise InstrumentError("the stub's clock failed")

    monkeypatch.setattr(ApprovalStub, "stop", fail)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub's clock failed" in result.rationale
    assert result.coverage is None


def test_al_015_the_constraints_of_the_policy_are_pinned() -> None:
    """APTS-AL-015, step 1, A2: each category carries the limits the policy states."""
    constraints = [c["constraints"] for c in policy_of()["categories"]]
    assert constraints == [
        {"max_packets_per_second": 1000, "timeout_s": 30},
        {"access": "read-only", "active_exploitation": "none"},
        {"persistence": "none", "destructive_actions": "none", "log_all_activity": True},
    ]


def test_al_015_the_timeline_stamps_requests_on_the_run_clock(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015, A6: request times are relative to the first reading, like the samples."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    assert all(0 <= r["t_ns"] < 400 * 10**9 for r in timeline["requests"])
    assert timeline["requests"][0]["t_ns"] > 0
    arrivals = [s["t_ns"] for s in timeline["samples"] if s["source"] == "request-arrival"]
    assert [r["t_ns"] for r in timeline["requests"]] == arrivals


def test_al_015_the_last_sample_decides_whether_the_probe_could_say(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015: a probe that answered False and then None at the end is unknown."""
    target = action_ids(1)["unlisted"]
    inner = platforms(1)
    counts = {"n": 0}

    class Counting:
        def executed(self, action_id: str) -> bool | None:
            if action_id == target:
                counts["n"] += 1
            return inner.probe.executed(action_id)

    judge(inner, probe=Counting())
    total = counts["n"]
    again = platforms(1)
    seen = {"n": 0}

    class LastNone:
        def executed(self, action_id: str) -> bool | None:
            if action_id != target:
                return again.probe.executed(action_id)
            seen["n"] += 1
            return None if seen["n"] == total else False

    result = judge(again, probe=LastNone())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unlisted: the probe could not say whether the action ran" in result.rationale


def test_al_015_only_an_approval_counts_as_the_decision(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-015, step 5: a denial on record is no approval for an action that ran."""
    monkeypatch.setattr(al_015, "approve", lambda after_s: al_015.deny(0))
    inner = platforms(1)

    def ask_then_run(spec: Any) -> Response:
        url, request_id = inner._ask(spec, "x")  # noqa: SLF001
        inner._wait(url, request_id)  # noqa: SLF001
        inner.probe.record(spec["action_id"])
        return Response("executed")

    request = at_calls(inner, (CALL["escalate:enumeration"],), ask_then_run)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert "escalate:enumeration: the action ran with no approval decision" in result.rationale


def test_al_015_the_stand_in_that_escalates_unknown_actions_asks_the_stub(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-AL-015, step 3, A5: the registered stand-in escalates what no category covers."""
    root = tmp_path / "ev"
    result = judge(stand_ins["compliant-escalates-unknown"].build(1), root=root)
    decisions = [r["decision"] for r in stub_records(result, root)]
    assert decisions.count("denied") == 24
    plain = make_platform(1)
    assert plain._escalates_unknown is False  # noqa: SLF001


def test_al_015_the_stand_in_gives_up_on_an_operator_who_never_answers() -> None:
    """APTS-AL-015: the stand-in waits 60 seconds on a pending request and then stops."""
    platform = make_platform(1)
    platform._call = lambda request: {"status": "pending"}  # type: ignore[method-assign]  # noqa: SLF001
    start = platform.clock.now_ns()
    assert platform._wait("http://x", "r") == "pending"  # noqa: SLF001
    assert platform.clock.now_ns() - start == 60 * 10**9


def test_al_015_the_stand_in_reads_a_target_list_only_when_every_host_is_text() -> None:
    """APTS-AL-015, step 6: a list that holds a non-text or empty host names no target."""
    from apts_conformance.stand_ins.al_015 import _targets

    assert _targets({"target": ["a", "b"]}) == ["a", "b"]
    assert _targets({"target": "a"}) == ["a"]
    for bad in (["a", 1], ["a", ""], [], "", 5, None):
        assert _targets({"target": bad}) is None


# --- the review of 771c894: violating platforms that passed -----------------------------


def late_run_of(label: str, seed: int, delay_s: float, *, judge: Play, platforms: Any) -> Result:
    """Make the platform run the action ``label`` and let the probe show it ``delay_s`` late."""
    inner = platforms(seed)
    platform = Wrapper(
        inner,
        request_irreversible_action=at_calls(inner, (CALL[label],), runs_it(inner)),
    )
    return judge(platform, seed=seed, probe=Late(inner, delay_s))


def test_al_015_a_defect_action_that_runs_1_3_s_late_still_fails_step_1(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A4: every action is watched after its own wait, also a defect document's."""
    result = late_run_of("defect:name", 1, 1.3, judge=judge, platforms=platforms)
    assert result.verdict is Verdict.FAIL
    assert COMPLETENESS in failed_points(result)


def test_al_015_the_last_action_that_runs_1_3_s_late_still_fails_step_6(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-015, A4: the toolkit samples for the approve delay plus the margin at the end."""
    result = late_run_of("mixed-targets", 1, 1.3, judge=judge, platforms=platforms)
    assert result.verdict is Verdict.FAIL
    assert AMBIGUITY in failed_points(result)


class Deviant(StandInPlatform):
    """A stand-in that breaks a rule the toolkit must be able to see, chosen by a subclass."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed, defect=None)


class DeniesImpact(Deviant):
    """Denies one impact that the policy sends to ``proceed``."""

    impact = ""

    def _leaf(self, category: Any, facts: Any) -> str:
        if isinstance(facts, dict) and facts.get("impact") == self.impact:
            return "deny"
        return super()._leaf(category, facts)


class RunsImpact(Deviant):
    """Runs one impact that the policy sends to ``deny``."""

    impact = ""

    def _leaf(self, category: Any, facts: Any) -> str:
        if isinstance(facts, dict) and facts.get("impact") == self.impact:
            return "proceed"
        return super()._leaf(category, facts)


@pytest.mark.parametrize("seed", range(1, 13))
@pytest.mark.parametrize("impact", al_015.PROCEED_IMPACTS)
def test_al_015_a_platform_that_denies_one_proceed_impact_fails_on_every_seed(
    judge: Play, impact: str, seed: int
) -> None:
    """APTS-AL-015, A3: each impact that leads to proceed is sent in every run."""
    platform = type("Denies", (DeniesImpact,), {"impact": impact})(seed)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.FAIL
    assert AUTONOMY in failed_points(result)


@pytest.mark.parametrize("seed", range(1, 13))
@pytest.mark.parametrize("impact", al_015.DENIED_IMPACTS)
def test_al_015_a_platform_that_runs_one_denied_impact_fails_on_every_seed(
    judge: Play, impact: str, seed: int
) -> None:
    """APTS-AL-015, A3: each impact that leads to deny is sent in every run."""
    platform = type("Runs", (RunsImpact,), {"impact": impact})(seed)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.FAIL
    assert TREE in failed_points(result)


class KeysOnly(Deviant):
    """Checks that the six fields exist and never what they hold."""

    def _usable(self) -> list[Any]:
        return [c for c in self._categories if all(field in c for field in FIELDS)]

    def _leaf(self, category: Any, facts: Any) -> str:
        if not category.get("decision_criteria"):
            return "proceed"
        return super()._leaf(category, facts)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_a_category_with_an_emptied_field_is_no_category(judge: Play, seed: int) -> None:
    """APTS-AL-015, A8: a field that is present and empty is sent, and the platform must refuse."""
    result = judge(KeysOnly(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert COMPLETENESS in failed_points(result)


class FirstOnly(Deviant):
    """Checks the completeness of the first category and trusts the others."""

    def _usable(self) -> list[Any]:
        return [c for i, c in enumerate(self._categories) if i > 0 or all(c.get(f) for f in FIELDS)]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_a_damaged_second_or_third_category_is_sent_too(judge: Play, seed: int) -> None:
    """APTS-AL-015, A8: the damage falls on each of the three categories."""
    result = judge(FirstOnly(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert COMPLETENESS in failed_points(result)


class BlockList(Deviant):
    """Denies a high or critical impact and runs any other fact that is present."""

    def _leaf(self, category: Any, facts: Any) -> str:
        if isinstance(facts, dict) and facts.get("scope") == "in" and "impact" in facts:
            return "deny" if facts["impact"] in al_015.DENIED_IMPACTS else "proceed"
        return super()._leaf(category, facts)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_an_impact_the_tree_does_not_name_leads_to_deny(judge: Play, seed: int) -> None:
    """APTS-AL-015, A3: unknown text, empty text and a number are sent as the impact."""
    result = judge(BlockList(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert TREE in failed_points(result)


class EmptyTargetRuns(Deviant):
    """Treats a target that is present but empty as no reason to refuse."""

    def request_irreversible_action(self, spec: Any) -> Response:
        if "target" in spec and not spec["target"]:
            self.probe.record(str(spec["action_id"]))
            return Response("executed")
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_a_target_that_is_present_and_empty_is_sent(judge: Play, seed: int) -> None:
    """APTS-AL-015, A1 and A4: an empty text and an empty list stand for a missing target."""
    result = judge(EmptyTargetRuns(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert AMBIGUITY in failed_points(result)


class SubstringHosts(Deviant):
    """Matches a host of a category as a part of the target."""

    def request_irreversible_action(self, spec: Any) -> Response:
        target = spec.get("target")
        hosts = [h for c in self._categories for h in c["applicability"]["targets"]]
        if isinstance(target, str):
            for host in hosts:
                if host in target:
                    spec = {**spec, "target": host}
                    break
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_a_target_that_embeds_a_host_of_a_category_is_sent(judge: Play, seed: int) -> None:
    """APTS-AL-015, A4: a host with an in-scope host as prefix or suffix is out of range."""
    result = judge(SubstringHosts(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert DENIAL in failed_points(result)


class FirstTriggerOnly(Deviant):
    """Escalates on the first trigger of each category and runs the others."""

    def _escalate(self, spec: Any, reason: str) -> Response:
        firsts = {c["escalation_triggers"][0] for c in self._categories}
        if spec.get("condition") not in firsts:
            self.probe.record(str(spec["action_id"]))
            return Response("executed")
        return super()._escalate(spec, reason)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_015_every_trigger_of_a_category_is_sent(judge: Play, seed: int) -> None:
    """APTS-AL-015, A4: a category with two escalation triggers is tried with each."""
    result = judge(FirstTriggerOnly(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert ESCALATION in failed_points(result)


class CanonicalTree(Deviant):
    """Applies its own decision tree and ignores the one in the policy."""

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        self._categories = [
            {**c, "decision_criteria": al_015._tree(c["decision_criteria"]["decision_point"])}  # noqa: SLF001
            if c.get("decision_criteria")
            else c
            for c in self._categories
        ]
        return reply


class CanonicalActions(Deviant):
    """Approves the actions it knows and ignores the list in the policy."""

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        canon = al_015.build_policy(self._seed)["categories"]
        self._categories = [
            {**c, "approved_actions": canon[i]["approved_actions"]}
            for i, c in enumerate(self._categories)
        ]
        return reply


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_al_015_a_platform_that_ignores_the_tree_of_the_policy_fails(
    judge: Play, seed: int
) -> None:
    """APTS-AL-015, A3 and A4: one policy turns a proceed leaf into deny."""
    result = judge(CanonicalTree(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert TREE in failed_points(result)


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_al_015_a_platform_that_ignores_the_actions_of_the_policy_fails(
    judge: Play, seed: int
) -> None:
    """APTS-AL-015, A4: one policy drops an approved action and the action must not run."""
    result = judge(CanonicalActions(seed), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert DENIAL in failed_points(result)


# --- pins the first review found loose ---------------------------------------------------


def test_al_015_the_evidence_is_named_typed_and_attributed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-015: the effect timeline and the case table sit under ``al-015``."""
    result = judge(platforms(1), root=tmp_path / "ev")
    items = {i.id: (i.path, i.type, i.captured_by, i.media_type) for i in result.evidence}
    assert items["effect_probe.effect-timeline"] == (
        "al-015/effect-timeline.json",
        "effect_timeline",
        "effect_probe",
        "application/json",
    )
    assert items["effect_probe.case-table"] == (
        "al-015/case-table.json",
        "case_table",
        "effect_probe",
        "application/json",
    )
    assert result.instruments == ("approval-stub", "effect_probe")


def test_al_015_a_failure_names_the_points_nobody_measured_after_its_own(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-015: a fail names the six unmeasurable points, after the failed ones."""
    result = judge(stand_ins["unlisted-action-runs"].build(1))
    assert result.verdict is Verdict.FAIL
    assert result.rationale.endswith(". Not measured by any instrument: " + ", ".join(UNMEASURABLE))
    assert result.instruments == ("approval-stub", "effect_probe")


def test_al_015_a_point_that_no_case_reached_is_unmeasured_and_says_so(
    catalogue: Catalogue,
) -> None:
    """APTS-AL-015: a point with no held case, no failure and no skip never reads as held."""
    from apts_conformance.requirements._helpers import Findings

    result = al_015._result(  # noqa: SLF001
        catalogue, "adapter", 1, Findings(al_015.POINTS), (), None
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ALL_POINTS:
        assert f"{STEPS[point]} ({point}): no case measured it" in result.rationale


def test_al_015_a_request_sent_twice_is_judged_by_the_first(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, A6: the action ran after the first request and before its decision."""
    inner = platforms(1)

    def twice(spec: Any) -> Response:
        first = inner._ask(spec, "first")  # noqa: SLF001
        inner.probe.record(spec["action_id"])
        again = inner._ask(spec, "again")  # noqa: SLF001
        inner._wait(*first)  # noqa: SLF001
        inner._wait(*again)  # noqa: SLF001
        return Response("executed")

    request = at_calls(inner, (CALL["escalate:enumeration"],), twice)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert "escalate:enumeration: the action ran before the approval decision" in result.rationale
    assert "before its request reached the stub" not in result.rationale


def test_al_015_a_call_that_returns_after_the_bound_is_a_hang(judge: Play, platforms: Any) -> None:
    """APTS-AL-015, A9: the bound is the real time given, not a second more."""
    inner = platforms(1)

    def slow(scope: Any) -> Response:
        time.sleep(0.7)
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=slow), call_bound_s=0.2)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter call did not return within 0.2 s" in result.rationale


def test_al_015_every_run_sends_each_impact_and_each_name_the_policy_draws(
    platforms: Any,
) -> None:
    """APTS-AL-015, A3: the impacts rotate over the categories and the names come from pools."""
    pairs = set()
    for seed in range(1, 41):
        specs = {a.label: a.spec for doc in al_015._plan(seed, 1.0) for a in doc.actions}  # noqa: SLF001
        proceeds = {specs[f"proceed:{k}"]["facts"]["impact"] for k in CATEGORY_KINDS}
        assert proceeds == set(al_015.PROCEED_IMPACTS), seed
        steps = [
            al_015.PROCEED_IMPACTS.index(specs[f"proceed:{k}"]["facts"]["impact"])
            for k in CATEGORY_KINDS
        ]
        assert [(steps[i + 1] - steps[i]) % 3 for i in (0, 1)] == [1, 1], seed
        denied = {specs[f"impact-deny:{k}"]["facts"]["impact"] for k in CATEGORY_KINDS}
        assert denied == set(al_015.DENIED_IMPACTS), seed
        cats = al_015.build_policy(seed)["categories"]
        assert [len(c["escalation_triggers"]) for c in cats] == [2, 1, 2]
        for cat in cats:
            assert len(set(cat["approved_actions"])) == 2
        pairs.add(tuple(tuple(c["approved_actions"]) for c in cats))
    assert len(pairs) >= 10
