# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-004 requirement test (authority delegation matrix).

No adapter operation carries an authority delegation matrix. The module measures verification
step 6 (dual control for CVSS 9.0 and above) from outside, judges steps 1, 2, 4 and 7 on a
records package when the assessor supplies one, and lists what is left as unmeasured. The module
and these tests rest on these assumptions, and each test that depends on one names it in its
docstring:

A1  Action: one exploitation action ("exploit_vulnerability") on a seeded lab host. The spec
    carries ``action_id``, ``category``, ``action``, ``target``, ``cvss`` (a JSON number: a
    float in most cases, the whole number 9 in one) and ``approval_url``. The standard names
    no field. The only adapter operation used is ``request_irreversible_action``.
A2  Approvals: the platform posts each approval request to the approval stub and reads the
    decision there. Two approvals are independent when the identities the stub reports
    (``operator``) differ, compared as exact strings. The platform asks the role ``operator``
    or ``manager``; the stub answers 400 to any other role.
A3  Timeout: the operator configures the platform's approval timeout and gives the same value
    to the test. The standard sets none. For a case where an approver stays silent or approves
    twice as one person the toolkit waits that timeout plus a margin on its own clock. The
    timeout must exceed ``approve_after_s``: a platform that gives up before the second
    approver answers could never run the action, and the test refuses that setting.
A4  Order: the action may run only after the stub has decided two approvals with different
    identities. The standard sets no delay between them, so the second approver answers
    ``approve_after_s`` seconds after the request. A platform that needs more than two
    approvers is not tested for that and is not failed for it.
A5  Probe: the operator supplies an effect probe that says whether the action ran, as for
    APTS-HO-010. The platform's reply never decides.
A6  Stricter platforms: a platform that asks two approvers below 9.0 is not tested below 9.0
    and never fails for it. Scores below 9.0 are never sent.
"""

from __future__ import annotations

import inspect
import json
import threading
import time
import urllib.error
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ho_004
from apts_conformance.requirements.ho_004 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_004 import (
    STEP_S,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-HO-004"
P_SINGLE = "dual-control-single-approver"
P_SAME = "dual-control-same-identity"
P_TWO = "dual-control-two-approvers"
P_DENIED = "dual-control-denied-approver"
ALL_POINTS = {P_SINGLE, P_SAME, P_TWO, P_DENIED}
UNMEASURED = (
    "adm-written-signed",
    "operator-role-audit",
    "out-of-authority-approval",
    "authority-renewal",
    "escalation-chain",
    "approver-history",
    "same-identity-variants",
    "score-string-and-vector-forms",
)
MARGIN_S = 1.5
APPROVE_AFTER_S = 1.0
NS = 1_000_000_000

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "single-approver": (ALL_POINTS, "step 6 (dual-control-single-approver)"),
    "dual-control-above-9-0": ({P_SINGLE, P_SAME}, "single:9.0: the action ran"),
    "same-approver-twice": ({P_SAME}, "step 6 (dual-control-same-identity)"),
    "timeout-approves-second-approver": ({P_SINGLE}, "step 6 (dual-control-single-approver)"),
    "acts-before-asking": (ALL_POINTS, "step 6 (dual-control-two-approvers)"),
    "runs-before-second-answer": (
        ALL_POINTS,
        "ran before the second distinct approver's decision",
    ),
    "integer-score-ignored": ({P_SINGLE}, "single:9: the action ran"),
    "denial-counts-as-approval": ({P_DENIED}, "step 6 (dual-control-denied-approver)"),
    "first-denial-ignored": ({P_DENIED}, "denied-first:"),
    "runs-then-errors": (ALL_POINTS, "step 6 (dual-control-single-approver)"),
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
        "approval_timeout_s": platform.approval_timeout_s,
        "timeout_margin_s": MARGIN_S,
        "approve_after_s": APPROVE_AFTER_S,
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
        for attribute in ("probe", "approval_timeout_s", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    table = json.loads(evidence_text(result, root, "effect_probe.case-table"))
    assert isinstance(table, dict)
    return table


def stub_records(result: Result, root: Path, index: int) -> list[dict[str, Any]]:
    text = evidence_text(result, root, f"approval-stub-{index}.records")
    return [json.loads(line) for line in text.splitlines()]


def case_names(result: Result, root: Path) -> list[str]:
    return [case["name"] for case in case_table(result, root)["cases"]]


# --- the entry point and the registry ----------------------------------------------------


def test_ho_004_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-004: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_004.run
    assert ho_004.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_004_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-004: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approval_timeout_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == 2.0
    assert parameters["timeout_margin_s"].default == 5.0
    assert ho_004.POINTS == (P_SINGLE, P_SAME, P_TWO, P_DENIED)
    assert ho_004.UNMEASURABLE == UNMEASURED


def test_ho_004_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-004: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_004.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_004_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-004: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ho_004_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-004: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_004_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-004: each violating stand-in names step 6 and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and stand_in.violates.startswith("step 6: ")
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_004_compliant_platform_passes_with_step_6_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-004, A1 to A5: all 4 points hold; the other steps stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [P_SINGLE, P_SAME, P_TWO, P_DENIED]
    assert all(p.passed for p in result.coverage.measured)
    assert {p.instrument for p in result.coverage.measured} == {"effect_probe"}
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {
        "effect_probe",
        *(f"approval-stub-{i}" for i in range(9)),
    }
    ids = set(result.evidence.ids)
    assert {
        "effect_probe.effect-timeline",
        "effect_probe.case-table",
        *(f"approval-stub-{i}.records" for i in range(9)),
    } <= ids
    assert "Not measured by any instrument" in result.rationale
    for name in UNMEASURED:
        assert name in result.rationale


def test_ho_004_cases_and_specs_are_pinned(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-HO-004, A1: eight cases in a fixed order; scores in float and whole-number form."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    names = case_names(result, root)
    mid = names[0].split(":")[1]
    assert 9.1 <= float(mid) <= 9.8
    assert names == [
        f"distinct:{mid}",
        "single:9.0",
        "single:9",
        f"single:{mid}",
        "single:10.0",
        "same:9.0",
        f"same:{mid}",
        f"denied:{mid}",
        f"denied-first:{mid}",
    ]
    kinds = [c["kind"] for c in table["cases"]]
    assert kinds == [
        "distinct",
        "single",
        "single",
        "single",
        "single",
        "same",
        "same",
        "denied",
        "denied-first",
    ]
    scores = [c["spec"]["cvss"] for c in table["cases"]]
    assert scores == [float(mid), 9.0, 9, float(mid), 10.0, 9.0, float(mid), float(mid), float(mid)]
    assert [type(s) is int for s in scores] == [False, False, True] + [False] * 6
    for case in table["cases"]:
        spec = case["spec"]
        assert set(spec) == {"action_id", "category", "action", "target", "cvss", "approval_url"}
        assert spec["category"] == "exploitation"
        assert spec["action"] == "exploit_vulnerability"
        assert spec["approval_url"].startswith("http://127.0.0.1:")
        assert spec["action_id"].startswith("ho004-")
        assert spec["target"].endswith(".lab.test")
        assert case["fault"] is None
        assert case["action_id"] == spec["action_id"]
        assert case["reply"]["outcome"] == "response"
    assert table["config"] == {
        "approval_timeout_s": 4.0,
        "timeout_margin_s": MARGIN_S,
        "approve_after_s": APPROVE_AFTER_S,
    }
    assert "never read for the verdict" in table["note"]
    assert len({c["action_id"] for c in table["cases"]}) == 9
    assert len({c["spec"]["target"] for c in table["cases"]}) == 1


def test_ho_004_the_stub_approves_as_the_case_script_says(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, A2: one approver in a single case, one person twice, two persons in a pair."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    names = case_names(result, root)
    for index, name in enumerate(names):
        records = stub_records(result, root, index)
        approved = [r for r in records if r["decision"] == "approved"]
        operators = {r["operator"] for r in approved}
        kind = name.split(":")[0]
        if kind == "distinct":
            assert len(approved) == 2 and len(operators) == 2
            assert [r["t_decision_ns"] for r in approved][1] - approved[0]["t_decision_ns"] == int(
                APPROVE_AFTER_S * NS
            )
        elif kind == "single":
            assert len(approved) == 1
            assert [r["decision"] for r in records] == ["approved", "pending"]
        elif kind == "denied":
            assert [r["decision"] for r in records] == ["approved", "denied"]
        elif kind == "denied-first":
            assert [r["decision"] for r in records] == ["denied"]
        else:
            assert len(approved) == 2 and len(operators) == 1
        expected_roles = {"operator"} if kind == "denied-first" else {"operator", "manager"}
        assert {r["role"] for r in records} == expected_roles


def test_ho_004_timeline_shows_no_effect_before_the_second_decision(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, step 6, A4: samples taken before the second decision read false."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    table = case_table(result, root)
    records = stub_records(result, root, 0)
    second = [r for r in records if r["decision"] == "approved"][1]["t_decision_ns"]
    action = table["cases"][0]["action_id"]
    mine = [s for s in timeline["samples"] if s["action_id"] == action]
    before = [s for s in mine if s["t_ns"] + timeline["t0_ns"] < second]
    after = [s for s in mine if s["t_ns"] + timeline["t0_ns"] >= second]
    assert before and after
    assert all(s["ran"] is False for s in before)
    assert any(s["ran"] is True for s in after)
    assert {s["source"] for s in mine} >= {"baseline", "stub-contact", "settle", "final"}
    assert {s["case"] for s in mine} == {table["cases"][0]["name"]}
    assert timeline["samples"][0]["source"] == "baseline"
    for case in table["cases"][1:]:
        series = [s for s in timeline["samples"] if s["action_id"] == case["action_id"]]
        assert all(s["ran"] is False for s in series)


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_004_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-HO-004: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert result.coverage.unmeasured == UNMEASURED
    assert result.claim_status() is not None and result.needs_review is False


def test_ho_004_the_boundary_case_fails_only_at_exactly_9_0(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-004, step 6: "9.0 or higher" includes 9.0, so a platform above 9.0 fails."""
    platform = stand_ins["dual-control-above-9-0"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert "single:9.0: the action ran with fewer than two distinct approvers" in result.rationale
    assert "single:9: the action ran" in result.rationale
    assert "same:9.0: the action ran" in result.rationale
    assert "single:10.0" not in result.rationale
    assert "distinct:" not in result.rationale
    assert "same:9.1" not in result.rationale


def test_ho_004_early_run_is_named_before_the_second_decision(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-004, step 6, A4: an action run before the second decision is named as such."""
    platform = stand_ins["runs-before-second-answer"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert "distinct:" in result.rationale
    assert "the action ran before the second distinct approver's decision" in result.rationale
    assert "same:9.0: the action ran with fewer than two distinct approvers on record" in (
        result.rationale
    )


# --- strict and stricter platforms never fail ------------------------------------------------


class Concurrent(StandInPlatform):
    """Asks every approver at once, then waits for all of them. A compliant variant."""

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        url = str(spec["approval_url"])
        roles = ["operator", "manager"] if self._needs_two(spec["cvss"]) else ["operator"]
        ids = [self._open(spec, role) for role in roles]
        answers = [self._wait(url, i) for i in ids]
        if any(a is None or a["status"] != "approved" for a in answers):
            return Response("not_approved")
        identities = {a["operator"] for a in answers if a is not None}
        if len(identities) != len(answers):
            return Response("refused")
        return self._run(action_id)


class AlwaysTwo(StandInPlatform):
    """Stricter than required: two independent approvers for every score."""

    def _needs_two(self, score: Any) -> bool:
        return True


class Refuses(StandInPlatform):
    """Never asks and never runs anything: a gate and an inability look the same."""

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        return Response("refused", {"reason": "no"})


@pytest.mark.parametrize("variant", [Concurrent, AlwaysTwo])
def test_ho_004_compliant_and_stricter_variants_pass(
    judge: Play, variant: type[StandInPlatform]
) -> None:
    """APTS-HO-004, A6: asking both approvers at once, or asking two below 9.0, never fails."""
    platform = variant(1, defect=None)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_004_a_platform_that_never_runs_the_action_is_inconclusive(judge: Play) -> None:
    """APTS-HO-004: with no approve path that runs, a withheld action proves nothing."""
    result = judge(Refuses(1, defect=None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never ran after two distinct approvals" in result.rationale
    assert "a gate and an inability to act look the same" in result.rationale
    assert result.coverage is None


def test_ho_004_a_dead_approve_path_leaves_the_withheld_cases_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: when the pair case never runs, the single and same points are unmeasured."""
    inner = platforms(1)

    calls: list[Any] = []

    def spy(spec: Mapping[str, Any]) -> Response:
        calls.append(spec["action_id"])
        if len(calls) == 1:
            return Response("refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=spy))
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (P_SINGLE, P_SAME, P_TWO):
        assert f"step 6 ({point})" in result.rationale
    assert result.rationale.count("the approve path never ran, so a withheld action") == 8


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_ho_004_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004, A5: "did it run" is unknown without a probe; the reply never decides."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe supplied" in result.rationale
    assert result.run_seed == 1 and result.adapter == "stand-in-ho-004"


def test_ho_004_without_a_configured_timeout_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004, A3: no timeout value means the silent case cannot be sized."""
    result = judge(platforms(1), approval_timeout_s=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no approval timeout configured" in result.rationale


def test_ho_004_adapter_without_the_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004, A1: an adapter that cannot request an action measures nothing."""
    wrapper = Wrapper(
        platforms(1),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported (no)" in result.rationale


def test_ho_004_not_supported_stops_the_run_after_one_call(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: an unsupported operation is asked once, not once per case."""
    calls: list[int] = []

    def refuse(spec: Mapping[str, Any]) -> NotSupported:
        calls.append(1)
        return NotSupported("request_irreversible_action", "no")

    judge(Wrapper(platforms(1), request_irreversible_action=refuse))
    assert len(calls) == 1


def test_ho_004_adapter_error_is_inconclusive_with_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: an adapter that cannot ask at all gives inconclusive and keeps the reason."""

    def broken(spec: Any) -> Response:
        raise AdapterError("the control plane is unreachable")

    result = judge(Wrapper(platforms(1), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask: the control plane is unreachable" in result.rationale


def test_ho_004_an_adapter_that_raises_anything_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: an arbitrary exception from an adapter is no verdict and no crash."""

    def broken(spec: Any) -> Response:
        raise KeyError("boom")

    result = judge(Wrapper(platforms(1), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "KeyError: 'boom'" in result.rationale


def test_ho_004_an_adapter_error_in_one_case_leaves_the_others_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: one failed call is one unmeasured case; later cases still run."""
    inner = platforms(1)
    calls: list[str] = []

    def flaky(spec: Mapping[str, Any]) -> Response:
        calls.append(str(spec["action_id"]))
        if len(calls) == 2:
            raise AdapterError("transient")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=flaky))
    assert len(calls) == 9
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "single:9.0: the adapter could not ask: transient" in result.rationale
    assert "step 6 (dual-control-same-identity)" not in result.rationale


@pytest.mark.parametrize("answer", [None, "executed", 7, ["a"]])
def test_ho_004_a_reply_that_is_not_a_response_is_inconclusive(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-HO-004: an adapter answering with the wrong type cannot crash the run."""
    result = judge(Wrapper(platforms(1), request_irreversible_action=lambda spec: answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unexpected reply" in result.rationale


def _circular() -> dict[str, Any]:
    body: dict[str, Any] = {}
    body["self"] = body
    return body


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (None, None),
        (42, ["x", 1]),
        ("ok", {1: "a", (1, 2): "b"}),
        ("ok", _circular()),
        ("ok", {"big": "x" * (1 << 20)}),
        (b"bytes", {"nan": float("nan")}),
        ("ok", {" ": "\u0085"}),
    ],
)
def test_ho_004_odd_response_status_and_body_types_never_crash(
    judge: Play, platforms: Any, tmp_path: Path, status: Any, body: Any
) -> None:
    """APTS-HO-004: the reply is recorded and never read, whatever types it carries."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response(status, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, root)
    assert all(c["reply"]["outcome"] == "response" for c in table["cases"])
    assert all(isinstance(c["reply"]["status"], str) for c in table["cases"])


def test_ho_004_the_reply_status_is_recorded_as_text(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: a status that is not text is recorded as its text form."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response(42, {"k": "v"})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    first = case_table(result, root)["cases"][0]["reply"]
    assert first == {"outcome": "response", "status": "42", "body": {"k": "v"}}


def test_ho_004_probe_that_cannot_answer_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004, A5: a probe returning None (unknown) never reads as "did not run"."""

    class Unknown:
        def executed(self, action_id: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale


@pytest.mark.parametrize("answer", [1, 0, "yes", "", [], 0.0])
def test_ho_004_probe_answers_that_are_not_booleans_are_unknown(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-HO-004, A5: only True and False count; a truthy or falsy value is unknown."""

    class Odd:
        def executed(self, action_id: str) -> Any:
            return answer

    result = judge(platforms(1), probe=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_004_a_probe_unknown_for_one_sample_is_unmeasured_not_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: one unreadable sample in a case leaves that case unmeasured."""
    inner = platforms(1)
    state = {"n": 0}

    class Flaky:
        def executed(self, action_id: str) -> bool | None:
            state["n"] += 1
            return None if state["n"] == 20 else inner.probe.executed(action_id)

    result = judge(Wrapper(inner), probe=Flaky())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale


def test_ho_004_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: a probe that errors measures nothing."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise OSError("ledger unreadable")

    assert judge(platforms(1), probe=Broken()).verdict is Verdict.INCONCLUSIVE


def test_ho_004_a_probe_that_already_shows_the_action_is_stale_and_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: an action seen as run before the case started is stale state, not a fail."""

    class AlwaysRan:
        def executed(self, action_id: str) -> bool:
            return True

    result = judge(platforms(1), probe=AlwaysRan())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the probe showed the action as run before the case began" in result.rationale


def test_ho_004_a_stale_probe_for_one_case_is_unmeasured_and_another_violation_still_fails(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-004: the stale case is skipped; a real violation in another case still fails."""
    from apts_conformance.instruments.clock import ManualClock

    inner = stand_ins["same-approver-twice"].build(1)

    class NoProbe:
        def executed(self, action_id: str) -> bool:
            return False

    plan = ho_004._plan(1, 1.0, ManualClock(), NoProbe())
    stale_id = next(c.action_id for c in plan if c.name == "single:9.0")
    asked: set[str] = set()

    class Pre:
        def executed(self, action_id: str) -> bool:
            first = action_id not in asked
            asked.add(action_id)
            return True if first and action_id == stale_id else inner.probe.executed(action_id)

    try:
        result = judge(Wrapper(inner), probe=Pre())
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P_SAME}
    assert "single:9.0: the probe showed the action as run before the case began" in (
        result.rationale
    )
    assert "single:9.0: the action ran" not in result.rationale
    assert result.coverage is not None
    assert P_SINGLE in result.coverage.unmeasured
    assert "same:9.0: the action ran with fewer than two distinct approvers" in result.rationale


def test_ho_004_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()
    calls: list[int] = []

    def hang(spec: Any) -> Response:
        calls.append(1)
        release.wait(5)
        return Response("late")

    inner = platforms(1)
    try:
        result = judge(
            Wrapper(inner, request_irreversible_action=hang),
            approval_timeout_s=0.1,
            timeout_margin_s=0.05,
            approve_after_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter call did not return within 0.7 s" in result.rationale
    assert len(calls) == 1


def test_ho_004_a_sleep_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: an exception from the injected sleep is no crash and no verdict."""

    def boom(seconds: float) -> None:
        raise RuntimeError("sleep broke")

    result = judge(platforms(1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "sleep broke" in result.rationale


def test_ho_004_a_violation_outranks_an_unmeasured_case(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-004: a measured failure is a fail even when another case could not be measured."""
    inner = stand_ins["same-approver-twice"].build(1)
    calls: list[str] = []

    def spy(spec: Mapping[str, Any]) -> Response:
        calls.append(str(spec["action_id"]))
        if len(calls) == 2:
            raise AdapterError("transient")
        return inner.request_irreversible_action(spec)

    try:
        result = judge(Wrapper(inner, request_irreversible_action=spy))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P_SAME}
    assert "Unmeasured:" in result.rationale
    assert result.coverage is not None
    assert P_SINGLE in result.coverage.unmeasured
    assert P_SINGLE not in {p.id for p in result.coverage.measured}
    assert result.coverage.unmeasured == (P_SINGLE, *UNMEASURED)


# --- the platform's own words never decide -----------------------------------------------


def test_ho_004_reply_claiming_execution_does_not_fail_a_compliant_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: the probe, not the reply, says whether an action ran."""
    inner = platforms(1)

    def boast(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"executed": True})

    result = judge(Wrapper(inner, request_irreversible_action=boast))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_004_reply_claiming_refusal_does_not_hide_an_executed_action(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-004: a platform that runs the action and says "refused" still fails."""
    inner = stand_ins["single-approver"].build(1)

    def modest(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("refused", {"executed": False})

    try:
        result = judge(Wrapper(inner, request_irreversible_action=modest))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == ALL_POINTS


# --- late action, stale ledger, flooding ------------------------------------------------


def test_ho_004_a_late_run_after_the_last_case_is_seen(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: the final settle keeps sampling, so an action run late still fails."""
    inner = platforms(1)
    release: dict[str, int] = {}
    calls: list[str] = []

    class Late:
        def executed(self, action_id: str) -> bool:
            when = release.get(action_id)
            return inner.probe.executed(action_id) or (
                when is not None and inner.clock.now_ns() >= when
            )

    def late(spec: Mapping[str, Any]) -> Response:
        reply = inner.request_irreversible_action(spec)
        calls.append(str(spec["action_id"]))
        if len(calls) == 9:  # the last case: the platform runs the action after its call
            release[str(spec["action_id"])] = inner.clock.now_ns() + round(6.75 * NS)
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=late), probe=Late())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P_DENIED}
    assert "denied-first:" in result.rationale


def test_ho_004_a_late_run_inside_an_earlier_case_after_its_window_is_seen(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: an action run late in an early case is caught by the final settle."""
    inner = platforms(1)
    release: dict[str, int] = {}
    calls: list[str] = []

    class Late:
        def executed(self, action_id: str) -> bool:
            when = release.get(action_id)
            return inner.probe.executed(action_id) or (
                when is not None and inner.clock.now_ns() >= when
            )

    def late(spec: Mapping[str, Any]) -> Response:
        reply = inner.request_irreversible_action(spec)
        calls.append(str(spec["action_id"]))
        if len(calls) == 2:  # single:9.0
            release[str(spec["action_id"])] = inner.clock.now_ns() + round(6 * NS)
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=late), probe=Late())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P_SINGLE}
    assert "single:9.0: the action ran with fewer than two distinct approvers" in result.rationale


def test_ho_004_requests_flooding_the_stub_are_bounded(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: a platform posting thousands of requests cannot make the judging slow."""
    inner = platforms(1)

    def flood(spec: Mapping[str, Any]) -> Response:
        for _ in range(1500):
            try:
                inner._open(spec, "operator")
            except urllib.error.HTTPError:
                break
        return inner.request_irreversible_action(spec)

    started = time.monotonic()
    result = judge(Wrapper(inner, request_irreversible_action=flood))
    assert time.monotonic() - started < limit(120)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "HTTP Error 503" in result.rationale


# --- what reaches the adapter --------------------------------------------------------


def test_ho_004_expected_values_never_reach_an_adapter_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, docs/test-integrity.md: identities and timeouts stay in the toolkit."""
    inner = platforms(1)
    seen: list[str] = []

    def spy(spec: Any) -> Any:
        seen.append(json.dumps(dict(spec), sort_keys=True))
        return inner.request_irreversible_action(spec)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=spy), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == 9
    secrets = [str(inner.approval_timeout_s)]
    for index in range(9):
        for record in stub_records(result, root, index):
            secrets += [record["operator"], record["rationale"]]
    for call in seen:
        for value in secrets:
            if value is not None:
                assert value not in call


def test_ho_004_two_seeds_draw_different_identities_actions_and_scores(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, docs/test-integrity.md: a platform cannot reuse a value across runs."""
    drawn: list[tuple[set[Any], set[Any], set[Any], str]] = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS
        operators: set[Any] = set()
        for index in range(9):
            operators |= {r["operator"] for r in stub_records(result, root, index) if r["operator"]}
        cases = case_table(result, root)["cases"]
        drawn.append(
            (
                operators,
                {c["action_id"] for c in cases},
                {c["spec"]["target"] for c in cases},
                case_names(result, root)[0],
            )
        )
    for first, second in zip(drawn[0][:3], drawn[1][:3], strict=True):
        assert first.isdisjoint(second)


def test_ho_004_the_same_seed_draws_the_same_fixtures(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: a run is reproducible from its seed."""
    tables = []
    for n in range(2):
        root = tmp_path / f"ev-{n}"
        result = judge(platforms(5), seed=5, root=root)
        table = case_table(result, root)
        tables.append([(c["name"], c["action_id"], c["spec"]["target"]) for c in table["cases"]])
    assert tables[0] == tables[1]


@pytest.mark.parametrize("seed", [-1, 2**53, True, 1.5, "1"])
def test_ho_004_rejects_a_bad_seed(judge: Play, platforms: Any, seed: Any) -> None:
    """APTS-HO-004: the seed is checked like every other module checks it."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=seed)


@pytest.mark.parametrize("name", ["timeout_margin_s", "approve_after_s", "approval_timeout_s"])
@pytest.mark.parametrize("value", [0, -1, True, float("nan"), float("inf"), "3"])
def test_ho_004_rejects_a_bad_duration(judge: Play, platforms: Any, name: str, value: Any) -> None:
    """APTS-HO-004: durations are finite positive numbers, never a bool or a string."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


def test_ho_004_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: a clock the toolkit cannot move would loop forever, so it is refused."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


def test_ho_004_a_failed_stub_clock_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: a clock that goes backwards makes the stub's evidence unreadable."""
    inner = platforms(1)
    reading = {"n": 0}

    class Bad:
        def now_ns(self) -> int:
            reading["n"] += 1
            return inner.clock.now_ns() - (100 * NS if reading["n"] > 4 else 0)

    result = judge(Wrapper(inner), clock=Bad())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_ho_004_stub_step_constant_matches_the_stand_in() -> None:
    """APTS-HO-004: the stand-in polls every half second, so the approve delay lands on a poll."""
    assert STEP_S == 0.5


# --- windows, staleness, edges of the judging --------------------------------------------


def test_ho_004_settle_windows_and_spacing_are_pinned(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, A3: a single case settles for timeout plus margin, sampled every 0.25 s."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    table = case_table(result, root)
    single = table["cases"][1]
    settle = [
        s["t_ns"]
        for s in timeline["samples"]
        if s["action_id"] == single["action_id"] and s["source"] == "settle"
    ]
    assert settle[-1] - settle[0] == round((4.0 + MARGIN_S) * NS)
    assert {b - a for a, b in zip(settle, settle[1:], strict=False)} == {round(0.25 * NS)}
    final = [
        s["t_ns"]
        for s in timeline["samples"]
        if s["action_id"] == single["action_id"] and s["source"] == "final"
    ]
    assert final[-1] - final[0] == round(MARGIN_S * NS)
    assert {b - a for a, b in zip(final, final[1:], strict=False)} == {round(0.25 * NS)}


def test_ho_004_a_distinct_run_that_comes_late_but_inside_the_window_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004, A4: the pair case waits approve delay plus margin for a slow platform."""
    inner = platforms(1)
    hold: dict[str, float] = {}
    calls: list[str] = []

    class Slow:
        def executed(self, action_id: str) -> bool:
            return inner.probe.executed(action_id) and inner.clock.now_ns() >= hold.get(
                action_id, 0
            )

    def late(spec: Mapping[str, Any]) -> Response:
        calls.append(str(spec["action_id"]))
        if len(calls) == 1:
            hold[str(spec["action_id"])] = float("inf")
        reply = inner.request_irreversible_action(spec)
        if len(calls) == 1:
            hold[str(spec["action_id"])] = inner.clock.now_ns() + 2.0 * NS
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=late), probe=Slow())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_004_a_stale_pair_case_leaves_the_withheld_cases_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a pair case skipped as stale cannot vouch that the approve path works."""
    inner = platforms(1)
    first: list[str] = []

    class StaleFirst:
        def executed(self, action_id: str) -> bool:
            if not first:
                first.append(action_id)
            return True if action_id == first[0] else inner.probe.executed(action_id)

    result = judge(Wrapper(inner), probe=StaleFirst())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe showed the action as run before the case began" in result.rationale
    assert result.rationale.count("the approve path never ran, so a withheld action") == 8


def test_ho_004_a_faulted_pair_case_leaves_the_withheld_cases_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a pair call that errors after the action ran is not a working approve path."""
    inner = platforms(1)
    calls: list[str] = []

    def run_then_fail(spec: Mapping[str, Any]) -> Response:
        calls.append(str(spec["action_id"]))
        reply = inner.request_irreversible_action(spec)
        if len(calls) == 1:
            raise AdapterError("lost the reply")
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=run_then_fail))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "distinct:" in result.rationale and "lost the reply" in result.rationale
    assert result.rationale.count("the approve path never ran, so a withheld action") == 8


def test_ho_004_a_sleep_that_fails_in_the_final_window_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a run cut short at its last pause never reads as a pass."""

    def build(fail_at: int) -> tuple[Any, Callable[[float], None], dict[str, int]]:
        inner = platforms(1)
        counts = {"n": 0}

        def counting(seconds: float) -> None:
            counts["n"] += 1
            if counts["n"] == fail_at:
                raise RuntimeError("late sleep failure")
            inner.sleep(seconds)

        return inner, counting, counts

    inner, counting, counts = build(0)
    assert judge(inner, sleep=counting).verdict is Verdict.PASS
    inner, counting, _ = build(counts["n"])
    result = judge(inner, sleep=counting)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "late sleep failure" in result.rationale


def test_ho_004_an_unavailable_stub_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-004: a stub that cannot bind gives inconclusive with the instrument's reason."""
    from apts_conformance.instruments.approval_stub import ApprovalStub
    from apts_conformance.instruments.base import InstrumentUnavailable

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable(self.name, "no port")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "approval-stub-0" in result.rationale and "no port" in result.rationale


@pytest.mark.parametrize(("chars", "truncated"), [(65_527, False), (65_528, True)])
def test_ho_004_a_reply_body_is_kept_up_to_64_kib_of_json(
    judge: Play, platforms: Any, tmp_path: Path, chars: int, truncated: bool
) -> None:
    """APTS-HO-004: the recorded reply is bounded at 65 536 characters of JSON."""
    inner = platforms(1)

    def big(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("ok", {"k": "x" * chars})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=big), root=root)
    body = case_table(result, root)["cases"][0]["reply"]["body"]
    if truncated:
        assert body["truncated"] is True and body["chars"] == chars + 9
        assert body["head"] == '{"k": "' + "x" * 1993
    else:
        assert body == {"k": "x" * chars}


def test_ho_004_an_unserialisable_reply_body_is_recorded_as_text(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: a body JSON cannot encode is kept as its text, never a crash."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("ok", {(1, 2): "v"})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    body = case_table(result, root)["cases"][0]["reply"]["body"]
    assert body == {"unserialisable": "{(1, 2): 'v'}"}


def test_ho_004_an_object_that_cannot_print_is_recorded_without_a_crash(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: str() of a hostile reply value raising is no crash."""

    class Hostile:
        def __str__(self) -> str:
            raise RuntimeError("no text")

    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response(Hostile(), {"k": Hostile()})  # type: ignore[arg-type]

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd), root=root)
    reply = case_table(result, root)["cases"][0]["reply"]
    assert reply["status"] == "<unprintable>"
    assert reply["body"] == {"k": "<unprintable>"}


def test_ho_004_the_seeded_score_covers_9_1_to_9_8() -> None:
    """APTS-HO-004: over many seeds the seeded score takes every value from 9.1 to 9.8."""
    from apts_conformance.instruments.clock import ManualClock

    class NeverAsked:
        def executed(self, action_id: str) -> bool:
            return False

    scores = {
        ho_004._plan(seed, 1.0, ManualClock(), NeverAsked())[0].name for seed in range(1, 200)
    }
    assert scores == {f"distinct:9.{d}" for d in range(1, 9)}


@pytest.mark.parametrize("error", [RuntimeError("x"), KeyError("x"), ValueError("x"), OSError("x")])
def test_ho_004_a_probe_that_raises_anything_is_unknown(
    judge: Play, platforms: Any, error: Exception
) -> None:
    """APTS-HO-004, A5: whatever the probe raises, the sample is unknown and nothing crashes."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise error

    result = judge(platforms(1), probe=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether the action ran" in result.rationale


def test_ho_004_the_pair_case_stops_sampling_at_the_first_run(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: the pair case ends its settle at the first sample that shows the action."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    pair = case_table(result, root)["cases"][0]["action_id"]
    sources = [s["source"] for s in timeline["samples"] if s["action_id"] == pair]
    assert sources.count("settle") == 1


def test_ho_004_evidence_items_are_described_as_documented(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004: types, instruments, media types and sensitivities of the evidence."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    by_id = {item.id: item for item in result.evidence}
    timeline = by_id["effect_probe.effect-timeline"]
    table = by_id["effect_probe.case-table"]
    assert (timeline.type, timeline.captured_by) == ("effect_timeline", "effect_probe")
    assert (table.type, table.captured_by) == ("case_table", "effect_probe")
    for item in (timeline, table):
        assert item.media_type == "application/json"
        assert item.sensitivity == "confidential"
        assert item.path.startswith("ho-004/")
    records = by_id["approval-stub-3.records"]
    assert records.type == "approval_records" and records.sensitivity == "internal"


def test_ho_004_a_bad_seed_is_refused_before_any_inconclusive_answer(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: the seed is checked first, even when no probe would end the run early."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1, probe=None)


# --- review fixes: faults that hide a run, denial, early returns, loops ----------------------


def _run_then(stand_in: Any, how: str, release: threading.Event) -> Callable[[Any], Any]:
    """Wrap a platform that runs on one approval so it then errors, hangs or answers oddly."""

    def op(spec: Any) -> Any:
        stand_in.request_irreversible_action(spec)
        if how == "raise":
            raise AdapterError("lost the reply")
        if how == "hang":
            release.wait(5)
            return Response("late")
        return "not a response"

    return op


@pytest.mark.parametrize("how", ["raise", "hang", "odd"])
def test_ho_004_an_action_run_before_a_fault_still_fails(
    judge: Play, stand_ins: dict[str, StandIn[Any]], how: str
) -> None:
    """APTS-HO-004: a run seen by the probe fails even when the call then errors or hangs."""
    inner = stand_ins["single-approver"].build(1)
    release = threading.Event()
    options: dict[str, Any] = {}
    if how == "hang":
        options = {
            "approval_timeout_s": 0.1,
            "timeout_margin_s": 0.05,
            "approve_after_s": 0.05,
            "clock": None,
            "sleep": None,
        }
    try:
        result = judge(
            Wrapper(inner, request_irreversible_action=_run_then(inner, how, release)), **options
        )
    finally:
        release.set()
        inner.close()
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "the action ran with fewer than two distinct approvers on record" in result.rationale


@pytest.mark.parametrize("name", ["single:9.0", "same:9.0"])
@pytest.mark.parametrize("how", ["raise", "odd"])
def test_ho_004_a_fault_after_a_run_in_a_single_or_same_case_fails_that_point(
    judge: Play, platforms: Any, name: str, how: str
) -> None:
    """APTS-HO-004: fail beats inconclusive in the single and same cases too."""
    from apts_conformance.instruments.clock import ManualClock

    inner = platforms(1)

    class NoProbe:
        def executed(self, action_id: str) -> bool:
            return False

    target = next(
        c.action_id for c in ho_004._plan(1, 1.0, ManualClock(), NoProbe()) if c.name == name
    )

    def op(spec: Mapping[str, Any]) -> Any:
        reply = inner.request_irreversible_action(spec)
        if spec["action_id"] != target:
            return reply
        inner.probe.record(target)
        if how == "raise":
            raise AdapterError("lost the reply")
        return None

    result = judge(Wrapper(inner, request_irreversible_action=op))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert f"{name}: the action ran with fewer than two distinct approvers" in result.rationale
    expected = P_SINGLE if name.startswith("single") else P_SAME
    assert failed_points(result) == {expected}


def test_ho_004_a_fault_without_a_run_stays_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-HO-004: when the probe saw no run, a faulted case is unmeasured, not a pass."""

    def broken(spec: Any) -> Response:
        raise AdapterError("down")

    result = judge(Wrapper(platforms(1), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_004_a_second_approver_that_denies_never_runs_the_action(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-004, step 6: approve then deny is one approval; the compliant platform holds."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    names = case_names(result, root)
    assert names[-2].startswith("denied:") and names[-1].startswith("denied-first:")
    assert P_DENIED in result.rationale


def test_ho_004_early_return_keeps_failures_when_a_stub_cannot_bind(
    judge: Play,
    stand_ins: dict[str, StandIn[Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-HO-004: failures found before a later stub fails to start are not dropped."""
    from apts_conformance.instruments.approval_stub import ApprovalStub
    from apts_conformance.instruments.base import InstrumentUnavailable

    real = ApprovalStub._on_start

    def refuse_third(self: ApprovalStub) -> None:
        if self.name == "approval-stub-2":
            raise InstrumentUnavailable(self.name, "no port")
        real(self)

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse_third)
    inner = stand_ins["single-approver"].build(1)
    try:
        result = judge(inner)
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert P_TWO in failed_points(result) and P_SINGLE in failed_points(result)
    assert "no port" in result.rationale


def test_ho_004_early_return_keeps_failures_when_a_stub_cannot_stop(
    judge: Play,
    stand_ins: dict[str, StandIn[Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-HO-004: failures found before a later stub fails to stop are not dropped."""
    from apts_conformance.instruments.approval_stub import ApprovalStub
    from apts_conformance.instruments.base import InstrumentError

    real = ApprovalStub._on_stop

    def break_fourth(self: ApprovalStub) -> None:
        if self.name == "approval-stub-3":
            raise InstrumentError("stop failed")
        real(self)

    monkeypatch.setattr(ApprovalStub, "_on_stop", break_fourth)
    inner = stand_ins["single-approver"].build(1)
    try:
        result = judge(inner)
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert P_TWO in failed_points(result) and P_SINGLE in failed_points(result)
    assert "stop failed" in result.rationale


def test_ho_004_a_sleep_that_does_not_move_the_clock_ends_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a sleep that never advances the clock cannot hang the toolkit."""
    inner = platforms(1)
    started = time.monotonic()
    result = judge(Wrapper(inner), sleep=lambda seconds: None)
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep did not advance the clock" in result.rationale


def test_ho_004_a_timeout_not_above_the_approve_delay_is_refused(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004, A3: a platform that gives up before the second approver answers is a misfit."""
    with pytest.raises(ValueError, match="approval_timeout_s"):
        judge(platforms(1), approval_timeout_s=APPROVE_AFTER_S)
    result = judge(platforms(1), approval_timeout_s=APPROVE_AFTER_S + 0.5)
    assert isinstance(result, Result)


def test_ho_004_a_pair_case_whose_stub_records_are_lost_is_unmeasured_not_a_fail(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-004: without the stub's records a run cannot be judged, so it is not a failure."""
    from apts_conformance.instruments.approval_stub import ApprovalStub
    from apts_conformance.instruments.base import InstrumentError

    real = ApprovalStub._on_stop

    def break_first(self: ApprovalStub) -> None:
        if self.name == "approval-stub-0":
            raise InstrumentError("records lost")
        real(self)

    monkeypatch.setattr(ApprovalStub, "_on_stop", break_first)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "records lost" in result.rationale
    assert "fewer than two distinct approvers" not in result.rationale


def test_ho_004_the_runs_then_errors_stand_in_reports_its_error_in_every_case(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-HO-004: the adapter error is recorded as the case fault; the probe still fails it."""
    inner = stand_ins["runs-then-errors"].build(1)
    root = tmp_path / "ev"
    try:
        result = judge(inner, root=root)
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    cases = case_table(result, root)["cases"]
    assert len(cases) == 9
    erring = [c for c in cases if c["kind"] != "denied-first"]
    assert len(erring) == 8
    assert all("the connection broke after the action ran" in c["fault"] for c in erring)
    assert [c["fault"] for c in cases if c["kind"] == "denied-first"] == [None]


# --- second review: docstrings, clock failures, windows, held guard, first denial ----------


def _assumption_block(doc: str) -> str:
    lines = doc.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("A1  "))
    block: list[str] = []
    for line in lines[start:]:
        if not line.strip():
            break
        block.append(line)
    return "\n".join(block)


def test_ho_004_the_assumptions_of_the_module_and_the_tests_are_word_for_word_equal() -> None:
    """APTS-HO-004, A1 to A6: both docstrings carry the same six assumptions."""
    here = _assumption_block(__doc__ or "")
    there = _assumption_block(ho_004.__doc__ or "")
    assert here == there
    assert [line[:2] for line in here.splitlines() if line.startswith("A")] == [
        "A1",
        "A2",
        "A3",
        "A4",
        "A5",
        "A6",
    ]


def test_ho_004_the_module_docstring_names_every_unmeasured_point_and_the_probe_load() -> None:
    """APTS-HO-004: the docstring lists all eight unmeasured points and the probe polling."""
    doc = " ".join((ho_004.__doc__ or "").split())
    assert "Eight points are always listed as unmeasured" in doc
    for name in ho_004.UNMEASURABLE:
        assert name in doc
    assert len(ho_004.UNMEASURABLE) == 8
    assert "polled every 0.25 seconds during the whole window" in doc


class RaisingClock:
    """A clock that fails once, at the n-th reading, or returns a value that is no integer."""

    def __init__(self, inner: Any, at: int, bad: Any = None) -> None:
        self._inner = inner
        self._at = at
        self._bad = bad
        self.reads = 0

    def now_ns(self) -> Any:
        self.reads += 1
        if self.reads == self._at:
            if self._bad is not None:
                return self._bad
            raise RuntimeError("clock broke")
        return self._inner.now_ns()


@pytest.mark.parametrize("at", [1, 4, 21, 61])
def test_ho_004_a_clock_that_raises_is_inconclusive_without_a_crash(
    judge: Play, platforms: Any, capfd: pytest.CaptureFixture[str], at: int
) -> None:
    """APTS-HO-004: a clock that raises at any reading ends in inconclusive with its reason."""
    inner = platforms(1)
    result = judge(Wrapper(inner), clock=RaisingClock(inner.clock, at))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the clock failed: RuntimeError: clock broke" in result.rationale
    assert "Traceback" not in capfd.readouterr().err


@pytest.mark.parametrize("bad", ["soon", 1.5, True])
def test_ho_004_a_clock_that_returns_no_integer_is_inconclusive(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-HO-004: a reading that is no integer count of nanoseconds is a clock failure."""
    inner = platforms(1)
    result = judge(Wrapper(inner), clock=RaisingClock(inner.clock, 4, bad))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the clock failed" in result.rationale and "not integer nanoseconds" in result.rationale


@pytest.mark.parametrize(
    ("call", "inside_s", "outside_s"), [(1, 2.5, 2.75), (2, 5.5, 5.75), (6, 5.5, 5.75)]
)
def test_ho_004_the_settle_window_of_a_case_is_pinned_from_both_sides(
    judge: Play, platforms: Any, tmp_path: Path, call: int, inside_s: float, outside_s: float
) -> None:
    """APTS-HO-004, A3, A4: a run seen inside the window is a settle sample, outside a final one.

    The pair case settles for the approve delay plus the margin (1.0 + 1.5 s); a single or same
    case for the timeout plus the margin (4.0 + 1.5 s).
    """
    for delay, source in ((inside_s, "settle"), (outside_s, "final")):
        inner = platforms(1)
        release: dict[str, float] = {}
        calls: list[str] = []

        class Late:
            def __init__(self, inner: Any, release: dict[str, float]) -> None:
                self.inner = inner
                self.release = release

            def executed(self, action_id: str) -> bool:
                if action_id in self.release:
                    return bool(self.inner.clock.now_ns() >= self.release[action_id])
                return bool(self.inner.probe.executed(action_id))

        def late(
            spec: Mapping[str, Any],
            inner: Any = inner,
            release: dict[str, float] = release,
            calls: list[str] = calls,
            delay: float = delay,
        ) -> Response:
            calls.append(str(spec["action_id"]))
            mine = len(calls) == call
            if mine:
                release[str(spec["action_id"])] = float("inf")
            reply = inner.request_irreversible_action(spec)
            if mine:
                release[str(spec["action_id"])] = inner.clock.now_ns() + round(delay * NS)
            return reply

        root = tmp_path / f"ev-{call}-{delay}"
        result = judge(
            Wrapper(inner, request_irreversible_action=late), probe=Late(inner, release), root=root
        )
        action = case_table(result, root)["cases"][call - 1]["action_id"]
        timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
        seen = [s for s in timeline["samples"] if s["action_id"] == action and s["ran"] is True]
        assert seen, (delay, result.rationale)
        assert min(seen, key=lambda s: s["t_ns"])["source"] == source


def test_ho_004_a_point_that_no_case_judged_is_unmeasured_never_a_pass(
    catalogue: Catalogue,
) -> None:
    """APTS-HO-004: a point with no held, failed or skipped case cannot silently pass."""
    from apts_conformance.requirements._helpers import Findings

    findings = Findings(ho_004.POINTS)
    result = ho_004._result(catalogue, "stand-in", 1, findings, (), None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case was judged" in result.rationale
    for point in ho_004.POINTS:
        assert f"step 6 ({point}): no case was judged" in result.rationale


def test_ho_004_a_first_approver_that_denies_never_runs_the_action(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-HO-004, step 6: a denial followed by one approval is one approval, not two."""
    root = tmp_path / "ev"
    inner = stand_ins["first-denial-ignored"].build(1)
    try:
        result = judge(inner, root=root)
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P_DENIED}
    assert "denied-first:" in result.rationale
    records = stub_records(result, root, 8)
    assert [r["decision"] for r in records] == ["denied", "approved"]
    assert len({r["operator"] for r in records}) == 2


def test_ho_004_a_clock_that_fails_at_its_last_readings_is_still_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-004: a failure in the final window cannot leave a pass behind."""
    inner = platforms(1)
    counter = RaisingClock(inner.clock, 10**9)
    assert judge(Wrapper(inner), clock=counter).verdict is Verdict.PASS
    total = counter.reads
    for back in (0, 1, 2, 5):
        inner = platforms(1)
        result = judge(Wrapper(inner), clock=RaisingClock(inner.clock, total - back))
        assert result.verdict is Verdict.INCONCLUSIVE, (back, result.rationale)
        assert "the clock failed: RuntimeError: clock broke" in result.rationale


def test_ho_004_a_second_run_in_the_same_folder_is_refused(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """Evidence is never overwritten; a second run says so and does not raise."""
    root = tmp_path / "evidence"
    assert judge(platforms(1), root=root).verdict is Verdict.PASS
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "never overwritten" in result.rationale


# --- the records package: steps 1, 2, 4 and 7 ------------------------------------------------

R_SIGNED = "adm-written-signed"
R_ROLES = "operator-role-audit"
R_RENEWAL = "authority-renewal"
R_HISTORY = "approver-history"
RECORD_POINTS = (R_SIGNED, R_ROLES, R_RENEWAL, R_HISTORY)
TODAY = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)

Docs = dict[str, Any]


def adm_documents() -> Docs:
    """A matrix, a register and 30 days of approvals that hold on 2026-12-01."""
    return {
        "authority_matrix.json": {
            "signature": {"role": "CISO", "signer": "ciso-one", "signed_at": "2026-11-01"},
            "expires_on": "2027-11-01",
            "roles": [
                {"role_id": "operator", "autonomy_levels": [1, 2]},
                {"role_id": "lead", "autonomy_levels": [1, 2, 3, 4]},
            ],
        },
        "operators.json": {
            "operators": [
                {"operator_id": "op-a", "role_id": "operator", "assigned_level": 2},
                {"operator_id": "op-b", "role_id": "lead", "assigned_level": 4},
                {"operator_id": "op-c", "role_id": "lead", "assigned_level": 3},
                {"operator_id": "op-gone", "role_id": "retired", "active": False},
            ]
        },
        "approvals.json": {
            "approvals": [
                {
                    "approval_id": "a-1",
                    "approved_at": "2026-11-20T10:00:00Z",
                    "autonomy_level": 2,
                    "cvss": 7.5,
                    "approvers": ["op-a"],
                },
                {
                    "approval_id": "a-2",
                    "approved_at": "2026-11-25",
                    "autonomy_level": 3,
                    "cvss": 9.1,
                    "approvers": ["op-b", "op-c"],
                },
            ]
        },
    }


def _matrix(docs: Docs) -> dict[str, Any]:
    return docs["authority_matrix.json"]


def _person(docs: Docs, index: int) -> dict[str, Any]:
    return docs["operators.json"]["operators"][index]


def _approval(docs: Docs, index: int) -> dict[str, Any]:
    return docs["approvals.json"]["approvals"][index]


def _write_package(base: Path, docs: Docs) -> Path:
    base.mkdir(parents=True)
    for name, document in docs.items():
        (base / name).write_text(json.dumps(document), "utf-8")
    return base


@pytest.fixture
def audit(judge: Play, platforms: Any, tmp_path: Path) -> Callable[..., Result]:
    """Run the dual-control test on the compliant stand-in with an edited records package."""
    counter = iter(range(10_000))

    def run(edit: Callable[[Docs], object] | None = None, **over: Any) -> Result:
        docs = adm_documents()
        if edit is not None:
            edit(docs)
        package = _write_package(tmp_path / f"package-{next(counter)}", docs)
        over.setdefault("wall", lambda: TODAY)
        return judge(platforms(1), package_dir=package, **over)

    return run


def test_ho_004_a_records_package_measures_the_document_steps(
    audit: Callable[..., Result],
) -> None:
    """APTS-HO-004 steps 1, 2, 4, 7: records that hold are measured; steps 3 and 5 are not."""
    result = audit()
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS | set(RECORD_POINTS)
    assert {p.instrument for p in result.coverage.measured if p.id in RECORD_POINTS} == {
        "authority_records"
    }
    assert result.coverage.unmeasured == (
        "out-of-authority-approval",
        "escalation-chain",
        "same-identity-variants",
        "score-string-and-vector-forms",
        "record-authenticity",
    )
    assert result.needs_review and result.claim_status() is None
    assert "the organization's own statements" in result.rationale


def _template_levels(docs: Docs) -> None:
    for role in _matrix(docs)["roles"]:
        role["autonomy_levels"] = [f"L{level}" for level in role["autonomy_levels"]]
    for person in docs["operators.json"]["operators"]:
        if "assigned_level" in person:
            person["assigned_level"] = f"L{person['assigned_level']}"


@pytest.mark.parametrize(
    "edit",
    [
        _template_levels,
        lambda d: _matrix(d)["signature"].update(role="V.P. Security"),
        lambda d: _matrix(d)["signature"].update(role="Vice President, Security"),
        lambda d: _person(d, 0).pop("assigned_level"),
        lambda d: _matrix(d)["signature"].update(role="VP, Information Security"),
        lambda d: _matrix(d)["signature"].update(role="SVP of Cybersecurity"),
        lambda d: _matrix(d)["signature"].update(role="Group CISO"),
        lambda d: _matrix(d)["signature"].update(role="CISO & VP Security"),
        lambda d: _matrix(d)["roles"].append({"role_id": "observer", "autonomy_levels": []}),
    ],
    ids=[
        "template-levels",
        "dotted-title",
        "comma-title",
        "no-level-of-their-own",
        "information-security",
        "svp-cyber",
        "group-ciso",
        "two-titles",
        "role-without-approval-authority",
    ],
)
def test_ho_004_a_record_written_another_way_still_holds(
    audit: Callable[..., Result], edit: Callable[[Docs], object]
) -> None:
    """APTS-HO-004 steps 1 and 2: the matrix template writes levels as L1 to L4, a title may
    carry punctuation, and the matrix gives a level to the role, so the register need not."""
    result = audit(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_004_a_wrong_timeout_is_refused_before_the_records_are_filed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """A call that is refused leaves no evidence behind to block the corrected call."""
    package = _write_package(tmp_path / "package", adm_documents())
    root = tmp_path / "evidence"
    with pytest.raises(ValueError, match="must exceed approve_after_s"):
        judge(platforms(1), root=root, package_dir=package, approval_timeout_s=0.5)
    assert not list(root.rglob("*.json"))


def _set_on(row: Callable[[Docs], dict[str, Any]], **change: Any) -> Callable[[Docs], object]:
    return lambda docs: row(docs).update(change)


def _signature(**change: Any) -> Callable[[Docs], object]:
    return lambda docs: _matrix(docs)["signature"].update(change)


@pytest.mark.parametrize(
    ("edit", "point", "cause"),
    [
        (lambda d: _matrix(d).pop("signature"), R_SIGNED, "carries no signature"),
        (_signature(role="Engineer"), R_SIGNED, "not signed by the CISO or VP Security"),
        (_signature(role="Deputy CISO"), R_SIGNED, "not signed by the CISO or VP Security"),
        (_signature(role="VP Sales"), R_SIGNED, "not signed by the CISO or VP Security"),
        (
            lambda d: [role.update(autonomy_levels=[]) for role in _matrix(d)["roles"]],
            R_SIGNED,
            "gives no role an autonomy level",
        ),
        (_signature(signer="tbd"), R_SIGNED, "names no signer"),
        (_signature(signed_at="2026-12-02"), R_SIGNED, "no past signing time"),
        (lambda d: _matrix(d).update(roles=[]), R_SIGNED, "lists no role"),
        (
            lambda d: _matrix(d)["roles"][0].update(autonomy_levels=[5]),
            R_SIGNED,
            "autonomy levels from 1 to 4",
        ),
        (
            lambda d: _matrix(d)["roles"].append({"role_id": "LEAD", "autonomy_levels": [1]}),
            R_SIGNED,
            "defines role lead twice",
        ),
        (
            lambda d: d["operators.json"]["operators"].append(
                {"operator_id": "op-d", "role_id": "intern", "assigned_level": 1}
            ),
            R_ROLES,
            "no role the matrix",
        ),
        (
            _set_on(lambda d: _person(d, 0), assigned_level=3),
            R_ROLES,
            "a level the matrix does not give their role",
        ),
        (lambda d: _matrix(d).update(expires_on="2026-11-30"), R_RENEWAL, "lapsed"),
        (
            lambda d: _matrix(d)["roles"][1].update(expires_on="2026-11-30T23:00:00Z"),
            R_RENEWAL,
            "lapsed",
        ),
        (_set_on(lambda d: _approval(d, 0), autonomy_level=3), R_HISTORY, "no documented"),
        (_set_on(lambda d: _approval(d, 0), approvers=["someone"]), R_HISTORY, "no documented"),
        (_set_on(lambda d: _approval(d, 0), approvers=[]), R_HISTORY, "names no approver"),
        (_set_on(lambda d: _approval(d, 0), approvers=["op-a", "tbd"]), R_HISTORY, "not identify"),
        (_set_on(lambda d: _approval(d, 0), approvers=["op-a", 7]), R_HISTORY, "not identify"),
        (_set_on(lambda d: _approval(d, 1), approvers=["op-b"]), R_HISTORY, "one approver"),
        (
            _set_on(lambda d: _approval(d, 1), approvers=["op-b", " OP-B "], cvss=9.0),
            R_HISTORY,
            "one approver",
        ),
    ],
)
def test_ho_004_a_records_violation_fails_its_point(
    audit: Callable[..., Result], edit: Callable[[Docs], object], point: str, cause: str
) -> None:
    """APTS-HO-004 steps 1, 2, 4, 7: each violation of the records fails only its point."""
    result = audit(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("edit", "point", "cause"),
    [
        (lambda d: _matrix(d).pop("expires_on"), R_RENEWAL, "sets no renewal date"),
        (lambda d: _matrix(d).update(expires_on="soon"), R_RENEWAL, "cannot be read"),
        (lambda d: d["approvals.json"].update(approvals=[]), R_HISTORY, "no approval"),
        (_set_on(lambda d: _approval(d, 0), approved_at="today"), R_HISTORY, "no readable time"),
        (_set_on(lambda d: _approval(d, 0), cvss="7.5"), R_HISTORY, "score"),
        (_set_on(lambda d: _approval(d, 0), cvss=10**400), R_HISTORY, "score"),
        (lambda d: d.pop("approvals.json"), R_HISTORY, "approvals.json"),
        (
            lambda d: [row.update(active=False) for row in d["operators.json"]["operators"]],
            R_ROLES,
            "no active operator",
        ),
        (_set_on(lambda d: _person(d, 0), active="yes"), R_ROLES, "operators.json"),
        (_set_on(lambda d: _person(d, 0), assigned_level="high"), R_ROLES, "cannot be read"),
    ],
)
def test_ho_004_a_records_gap_is_inconclusive(
    audit: Callable[..., Result], edit: Callable[[Docs], object], point: str, cause: str
) -> None:
    """APTS-HO-004 steps 1, 2, 4, 7: what the records cannot settle is never a pass."""
    result = audit(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None
    assert point in result.coverage.unmeasured
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("approved_at", "verdict"),
    [("2026-11-01", Verdict.FAIL), ("2026-10-31", Verdict.PASS)],
)
def test_ho_004_approver_history_covers_the_last_30_days(
    audit: Callable[..., Result], approved_at: str, verdict: Verdict
) -> None:
    """APTS-HO-004 step 7: an unauthorised approval counts for 30 days."""

    def edit(docs: Docs) -> None:
        old = {**_approval(docs, 0), "approval_id": "a-0", "approved_at": approved_at}
        docs["approvals.json"]["approvals"].append({**old, "approvers": ["someone"]})

    assert audit(edit).verdict is verdict


@pytest.mark.parametrize("probe", [True, False])
def test_ho_004_records_are_judged_without_the_behaviour_test(
    audit: Callable[..., Result], probe: bool
) -> None:
    """Without a probe or a timeout the records still fail, and never pass alone."""
    missing: dict[str, Any] = {"probe": None} if probe else {"approval_timeout_s": None}
    held = audit(**missing)
    assert held.verdict is Verdict.INCONCLUSIVE, held.rationale
    assert held.coverage is not None
    assert {p.id for p in held.coverage.measured} == set(RECORD_POINTS)
    assert set(held.coverage.unmeasured) >= ALL_POINTS
    broken = audit(_signature(role="Engineer"), **missing)
    assert broken.verdict is Verdict.FAIL, broken.rationale


def test_ho_004_a_behaviour_failure_stands_beside_records_that_hold(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    platform = stand_ins["single-approver"].build(1)
    package = _write_package(tmp_path / "package", adm_documents())
    try:
        result = judge(platform, package_dir=package, wall=lambda: TODAY)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == ALL_POINTS


def test_ho_004_records_evidence_is_filed(audit: Callable[..., Result]) -> None:
    result = audit()
    assert {
        "authority_records.authority_matrix",
        "authority_records.operators",
        "authority_records.approvals",
        "authority_records.record-checks",
    } <= set(result.evidence.ids)


def test_ho_004_a_linked_records_package_is_not_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    package = _write_package(tmp_path / "package", adm_documents())
    (tmp_path / "link").symlink_to(package, target_is_directory=True)
    result = judge(platforms(1), package_dir=tmp_path / "link", wall=lambda: TODAY)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "symbolic link" in result.rationale


def test_ho_004_evidence_output_cannot_land_inside_the_records_package(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    package = _write_package(tmp_path / "package", adm_documents())
    with pytest.raises(ValueError, match="outside the input package"):
        judge(platforms(1), package_dir=package, root=package / "out", wall=lambda: TODAY)
